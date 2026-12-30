import { ArrowClockwise, ArrowUpRight, BellRinging, Check, Checks } from '@phosphor-icons/react';
import { refreshBadge } from './inbox-link.js';
import './inbox.css';
import { useId, useState } from 'react';
import { z } from 'zod';
import { untrustedTextSchema } from '@panoptes/core/untrusted';
import { SEVERITIES } from '../enums.js';
import { formatTime, shortId } from '../format.js';
import { useLoad } from '../load.js';
import { errorCodeOf, pageOf } from '../api.js';
import {
  Button,
  ErrorNotice,
  Field,
  INPUT,
  Link,
  Mark,
  Pager,
  ScreenHeader,
  TableFrame,
  TableState,
  TD,
  TH,
  Text,
  useApp,
} from '../ui.js';

const delivery = z.enum([
  'off',
  'queued',
  'posting',
  'sent',
  'unknown',
  'failed',
  'grouped',
  'skipped',
]);
const deliveryLabel = {
  off: '',
  queued: 'Queued for Discord',
  posting: 'Sending to Discord',
  sent: 'Sent to Discord',
  unknown: 'Discord delivery unconfirmed',
  failed: 'Discord delivery failed',
  grouped: 'Grouped for Discord',
  skipped: 'Discord skipped',
};
const topicSchema = z.object({
  kind: z.string(),
  label: z.string(),
  inbox: z.boolean(),
  discord: z.boolean(),
  version: z.int(),
});
const preferences = z.object({
  topics: z.array(topicSchema).min(1),
  channel: z.enum(['ready', 'off', 'invalid', 'stale']),
  checked_at: z.string().nullable(),
  paused_until: z.string().nullable(),
  queued: z.int(),
  failed: z.int(),
  last_test: z.object({ delivery, created_at: z.string() }).nullable(),
});
type Preferences = z.infer<typeof preferences>;
type Topic = z.infer<typeof topicSchema>;
const notices = pageOf(
  z.object({
    id: z.guid(),
    subject_id: z.guid().nullable(),
    context: untrustedTextSchema.nullable(),
    severity: z.enum(SEVERITIES).nullable(),
    message: z.string(),
    href: z
      .string()
      .regex(
        /^\/(?:alerts|cases|cloud-posture\/runtime|jobs|providers|reports|(?:findings|cases|response)\/[a-f0-9-]{36})$/
      ),
    created_at: z.string(),
    read_at: z.string().nullable(),
    delivery,
    retry_at: z.string().nullable(),
  })
);

function Problem({ action, code }: { action: string; code: string }) {
  const { analytics } = useApp();
  return (
    <ErrorNotice
      code={code}
      capability={'notifications.' + action}
      surface="page"
      analytics={analytics}
    />
  );
}

const explanation = {
  ready: [
    'Discord configured',
    'Messages contain a fixed summary, severity, short reference and an optional link. Record titles stay here.',
  ],
  invalid: [
    'Discord needs attention',
    'The worker could not use the configured address. Check the webhook setting.',
  ],
  stale: ['Worker unavailable', 'No check-in for five minutes. Refresh after the worker restarts.'],
  off: [
    'Discord off',
    'Set a webhook on the worker to use Discord. The inbox works independently.',
  ],
};
function TeamDelivery({ settings, reload }: { settings: Preferences; reload: () => void }) {
  const { api, account } = useApp();
  const id = useId();
  const [selected, setSelected] = useState('finding');
  const [draft, setDraft] = useState<Topic | null>(null);
  const [saved, setSaved] = useState<Topic | null>(null);
  const [busy, setBusy] = useState<'test' | 'settings_set' | null>(null);
  const [confirmation, setConfirmation] = useState<string | null>(null);
  const [failure, setFailure] = useState<{ action: string; code: string } | null>(null);
  const loaded = settings.topics.find((t) => t.kind === selected) ?? settings.topics[0];
  if (!loaded) return null;
  const topic = saved?.kind === loaded.kind && saved.version > loaded.version ? saved : loaded;
  const current = draft ?? topic;
  const dirty = current.inbox !== topic.inbox || current.discord !== topic.discord;
  const last = !current.inbox && !settings.topics.some((t) => t.kind !== topic.kind && t.inbox);
  function reset(next: Topic | null) {
    setDraft(next);
    setConfirmation(null);
    setFailure(null);
  }
  async function submit(action: 'test' | 'settings_set') {
    if (busy) return;
    setBusy(action);
    setFailure(null);
    setConfirmation(null);
    try {
      if (action === 'test') {
        await api.call('notifications.test', {}, z.object({ queued: z.literal(true) }));
      } else {
        const { kind, inbox, discord, version } = current;
        const response = await api.call(
          'notifications.settings_set',
          { kind, inbox, discord, version },
          preferences
        );
        setSaved(response.topics.find((t) => t.kind === kind) ?? null);
        setDraft(null);
        setConfirmation(`Saved for ${current.label.toLowerCase()}.`);
      }
      reload();
    } catch (cause) {
      setFailure({ action, code: errorCodeOf(cause) });
    } finally {
      setBusy(null);
    }
  }
  const [label, detail] = explanation[settings.channel];
  const lastTest = settings.last_test;
  return (
    <aside
      aria-label="Team delivery"
      className="inbox-settings flex min-w-0 flex-col gap-4 border border-line bg-surface p-4"
    >
      <h2 className="font-semibold">
        <BellRinging size={19} aria-hidden="true" />
        Team delivery
      </h2>
      <div className="flex flex-col gap-1.5 text-xs text-muted">
        <p className="text-sm font-medium text-ink">{label}</p>
        <p>{detail}</p>
        {settings.checked_at ? <p>Checked {formatTime(settings.checked_at)}</p> : null}
        {settings.queued > 0 || settings.failed > 0 ? (
          <p className={settings.failed ? 'text-danger' : ''}>
            {settings.queued} queued, {settings.failed} failed or unconfirmed in 24 hours
          </p>
        ) : null}
        {settings.paused_until ? (
          <p>Delivery paused until {formatTime(settings.paused_until)}.</p>
        ) : null}
      </div>
      {account.role === 'admin' ? (
        <>
          <div className="flex flex-col gap-2">
            <Button
              disabled={settings.channel !== 'ready' || !!busy}
              busy={busy === 'test'}
              busyLabel="Queueing..."
              onClick={() => void submit('test')}
            >
              Send Discord test
            </Button>
            {lastTest ? (
              <p role="status" className="text-xs text-muted">
                Last test {formatTime(lastTest.created_at)}. {deliveryLabel[lastTest.delivery]}
                {lastTest.delivery === 'queued' ? '. Refresh to check delivery.' : ''}
              </p>
            ) : null}
          </div>
          <div className="flex flex-col gap-2 border-t border-line pt-3">
            <Field label="Notification type" htmlFor={id}>
              <select
                id={id}
                className={INPUT}
                value={topic.kind}
                disabled={dirty || !!busy}
                onChange={(event) => {
                  setSelected(event.target.value);
                  reset(null);
                }}
              >
                {settings.topics.map((t) => (
                  <option key={t.kind} value={t.kind}>
                    {t.label}
                  </option>
                ))}
              </select>
            </Field>
            <div className="flex flex-wrap gap-x-5 text-sm">
              {(['inbox', 'discord'] as const).map((key) => (
                <label className="inline-flex min-h-10 items-center gap-2" key={key}>
                  <input
                    type="checkbox"
                    className="size-4 accent-accent"
                    checked={current[key]}
                    disabled={!!busy}
                    onChange={(event) => reset({ ...current, [key]: event.target.checked })}
                  />
                  {key === 'inbox' ? 'Inbox' : 'Discord'}
                </label>
              ))}
            </div>
            <p className="text-xs text-muted">
              Applies to new notifications for everyone. Discord also requires a configured webhook.
            </p>
            {last ? (
              <p role="alert" className="text-xs text-danger">
                Keep at least one inbox topic enabled.
              </p>
            ) : null}
            <Button
              variant="primary"
              disabled={!dirty || last || !!busy}
              busy={busy === 'settings_set'}
              busyLabel="Saving..."
              onClick={() => void submit('settings_set')}
            >
              Save delivery
            </Button>
            {dirty ? (
              <Button variant="quiet" disabled={!!busy} onClick={() => reset(null)}>
                Discard changes
              </Button>
            ) : null}
            {confirmation ? (
              <p role="status" className="text-sm text-success">
                {confirmation}
              </p>
            ) : null}
          </div>
          {failure?.code === 'rate_limited' ? (
            <p role="alert" className="text-sm text-danger">
              One test per minute. Try again shortly.
            </p>
          ) : failure ? (
            <Problem {...failure} />
          ) : null}
        </>
      ) : (
        <p className="text-xs text-muted">Administrators manage team delivery.</p>
      )}
    </aside>
  );
}

export function InboxScreen() {
  const { api, account } = useApp();
  const [unread, setUnread] = useState(false);
  const [pages, setPages] = useState<string[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [receipt, setReceipt] = useState<string | null>(null);
  const cursor = pages.at(-1);
  const request = { unread, limit: 25, ...(cursor ? { cursor } : {}) };
  const inbox = useLoad(
    () => api.call('notifications.list', request, notices),
    JSON.stringify([account.id, request])
  );
  const prefs = useLoad(() => api.call('notifications.settings_get', {}, preferences), account.id);
  const items = inbox.data?.items ?? [];
  const pending = items.filter((row) => !row.read_at).map((row) => row.id);
  const next = inbox.data?.next_cursor;
  const locked = !!busy || inbox.loading;
  function clear() {
    setError(null);
    setReceipt(null);
  }
  function move(to: string[]) {
    clear();
    setPages(to);
  }
  function refresh() {
    clear();
    inbox.reload();
    prefs.reload();
    refreshBadge();
  }
  async function mark(ids: string[], which: string) {
    if (locked || !ids.length) return;
    clear();
    setBusy(which);
    try {
      const result = await api.call(
        'notifications.mark_read',
        { ids },
        z.object({ changed: z.int() })
      );
      setReceipt(result.changed ? `Marked ${result.changed} as read.` : 'Already read.');
      if (unread && ids.length === items.length && !next) setPages([]);
      refreshBadge();
      inbox.reload();
    } catch (cause) {
      setError(errorCodeOf(cause));
    } finally {
      setBusy(null);
    }
  }
  return (
    <div className="flex min-w-0 flex-col gap-5">
      <ScreenHeader title="Inbox">
        <Button
          onClick={refresh}
          disabled={!!busy}
          busy={inbox.loading || prefs.loading}
          busyLabel="Refreshing..."
        >
          <ArrowClockwise size={16} aria-hidden="true" />
          Refresh
        </Button>
      </ScreenHeader>
      <div className="grid min-w-0 items-start gap-5 lg:grid-cols-[minmax(0,1fr)_19rem]">
        <section aria-label="Your inbox" className="inbox-list flex min-w-0 flex-col gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="inbox-summary">
              <label className="inline-flex min-h-10 items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  className="size-4 accent-accent"
                  checked={unread}
                  disabled={locked}
                  onChange={(e) => {
                    setUnread(e.target.checked);
                    move([]);
                  }}
                />
                Unread only
              </label>
              {items.length > 0 && !inbox.error && !inbox.loading ? (
                <span className="inbox-scope">
                  <strong>{pending.length}</strong> unread on this page
                </span>
              ) : null}
            </div>
            <Button
              disabled={locked || !pending.length}
              busy={busy === 'page'}
              busyLabel="Marking..."
              onClick={() => void mark(pending, 'page')}
            >
              <Checks size={16} aria-hidden="true" /> Mark page read
            </Button>
          </div>
          {error ? <Problem action="mark_read" code={error} /> : null}
          {receipt ? (
            <p role="status" className="text-sm text-success">
              {receipt}
            </p>
          ) : null}
          <TableFrame label="Notifications">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Notification
                </th>
                <th scope="col" className={TH + ' text-right'}>
                  Status
                </th>
              </tr>
            </thead>
            <tbody>
              <TableState
                columns={2}
                loading={inbox.loading && !inbox.data}
                error={inbox.error ? <Problem action="list" code={inbox.error} /> : null}
                empty={!items.length}
                emptyText={
                  unread ? 'No unread notifications.' : 'New notifications will appear here.'
                }
              />
              {items.map((row) => (
                <tr key={row.id} data-unread={!row.read_at}>
                  <td className={TD + ' [overflow-wrap:anywhere]'}>
                    <Link to={row.href} className="inbox-entry">
                      <span>
                        <span>{row.message}</span>
                        <ArrowUpRight size={15} aria-hidden="true" />
                      </span>
                      {row.context ? (
                        <bdi className="ph-no-capture mt-1 block text-muted">
                          <Text value={row.context} />
                        </bdi>
                      ) : null}
                    </Link>
                    <div className="inbox-details mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
                      {row.severity ? <Mark value={row.severity} /> : null}
                      <time dateTime={row.created_at}>{formatTime(row.created_at)}</time>
                      {row.subject_id ? (
                        <span className="font-mono">{shortId(row.subject_id)}</span>
                      ) : null}
                      {row.delivery !== 'off' ? (
                        <span
                          className={
                            row.delivery === 'failed' || row.delivery === 'unknown'
                              ? 'text-danger'
                              : ''
                          }
                        >
                          {row.retry_at
                            ? 'Discord retry scheduled for ' + formatTime(row.retry_at)
                            : deliveryLabel[row.delivery]}
                        </span>
                      ) : null}
                    </div>
                  </td>
                  <td className={TD + ' text-right'}>
                    {row.read_at ? (
                      <span className="inline-flex min-h-9 items-center gap-1 text-xs font-medium text-muted">
                        <Check aria-hidden="true" size={15} /> Read
                      </span>
                    ) : (
                      <Button
                        className="!px-2"
                        disabled={locked}
                        busy={busy === row.id}
                        busyLabel="Marking..."
                        onClick={() => void mark([row.id], row.id)}
                      >
                        Mark read<span className="sr-only"> {shortId(row.id)}</span>
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </TableFrame>
          <Pager
            busy={locked}
            canNext={!!next}
            canPrevious={!!pages.length}
            onPrevious={() => move(pages.slice(0, -1))}
            onNext={() => {
              if (next) move([...pages, next]);
            }}
          />
        </section>
        {prefs.error ? (
          <Problem action="settings_get" code={prefs.error} />
        ) : prefs.data ? (
          <TeamDelivery settings={prefs.data} reload={prefs.reload} />
        ) : (
          <p className="text-sm text-muted">Loading delivery settings...</p>
        )}
      </div>
    </div>
  );
}

import { ArrowClockwise, CaretDown, CaretRight, DownloadSimple } from '@phosphor-icons/react';
import { CONTROL_LIMIT, CONTROL_NOTE, controlPacket } from '@panoptes/core/controls';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { errorCodeOf } from '../api.js';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import { navigate, useHistoryState } from '../navigation.js';
import { Button, ErrorNotice, Field, INPUT, Link, ScreenHeader, Text, useApp } from '../ui.js';
import {
  type Action,
  type Control,
  actions,
  ControlDialog,
  drillOutcomeLabels,
  evidenceKindLabels,
  registerView,
} from './controls-editor.js';
import { FrameworkCoveragePanel } from './framework-coverage.js';

const saved = z.object({
  framework: z.string().max(80).default(''),
  expanded: z.string().max(40).default(''),
  service_id: z.string().max(64).default(''),
});
const servicesSummarySchema = z.object({
  items: z.array(
    z.object({
      id: z.guid(),
      name: z.object({ untrusted: z.literal(true), text: z.string() }).readonly(),
    })
  ),
});
const labels = {
  approved: 'Approved',
  pending: 'Awaiting review',
  changes: 'Changes requested',
  expired: 'Expired',
};
const bar = 'flex flex-wrap items-center gap-2';
const link = 'font-semibold text-accent underline-offset-2 hover:underline';
const tone = (state: keyof typeof labels) =>
  state === 'approved'
    ? 'text-success'
    : state === 'expired' || state === 'changes'
      ? 'text-danger'
      : 'text-accent';
function matches(row: Control, search: string) {
  const query = search.trim().toLowerCase();
  return [row.id, row.title, row.owner?.text, ...row.evidence.map((r) => r.reference.text)].some(
    (t) => t?.toLowerCase().includes(query)
  );
}
function Status({ row }: { row: Control }) {
  const state = (['changes', 'pending', 'expired', 'approved'] as const).find((value) =>
    row.evidence.some((e) => e.status === value)
  );
  return state ? (
    <span className={tone(state) + ' text-xs font-semibold'}>
      {labels[state]} &middot; {row.evidence.length}{' '}
      {row.evidence.length === 1 ? 'reference' : 'references'}
    </span>
  ) : (
    <span className="text-xs text-muted">No evidence</span>
  );
}
function Details({ row, edit, open }: { row: Control; edit: boolean; open: (a: Action) => void }) {
  return (
    <section
      aria-label={'Evidence for ' + row.id}
      className="space-y-4 border-t border-line bg-page p-3 sm:p-4"
    >
      <div className={bar + ' justify-between'}>
        <p className="text-sm text-muted">
          {row.area ? 'Reports cover ' + row.area + '.' : 'No mapped check in Reports.'}
        </p>
        <div className={bar}>
          <Button onClick={() => open({ kind: 'history', row })}>History</Button>
          {edit ? (
            <>
              <Button onClick={() => open({ kind: 'assign', row })}>
                {row.owner ? 'Change owner' : 'Assign owner'}
              </Button>
              <Button
                variant="primary"
                disabled={row.evidence.length >= CONTROL_LIMIT}
                onClick={() => open({ kind: 'submit', row })}
              >
                Add evidence
              </Button>
            </>
          ) : null}
        </div>
      </div>
      {row.evidence.length ? (
        <ul className="space-y-3">
          {row.evidence.map((item) => (
            <li
              key={item.slot}
              className="space-y-2 rounded-lg border border-line bg-surface p-4 text-sm [overflow-wrap:anywhere]"
            >
              <div className={bar + ' justify-between'}>
                <h3 className="text-base font-semibold">
                  <bdi>
                    <Text value={item.reference} />
                  </bdi>
                  <span className="ml-2 font-mono text-xs font-normal text-muted">
                    [{evidenceKindLabels[item.evidence_kind]}
                    {item.drill_outcome ? ` / ${drillOutcomeLabels[item.drill_outcome]}` : ''}]
                  </span>
                </h3>
                <div className={bar}>
                  {item.expiring_soon ? (
                    <span className="text-xs font-semibold text-accent">Expiring soon</span>
                  ) : null}
                  <span className={tone(item.status) + ' font-semibold'}>
                    {labels[item.status]}
                  </span>
                </div>
              </div>
              <p className="whitespace-pre-line">
                <bdi>
                  <Text value={item.summary} />
                </bdi>
              </p>
              {item.review_note ? (
                <p className="whitespace-pre-line text-muted">
                  Review note &middot;{' '}
                  <bdi>
                    <Text value={item.review_note} />
                  </bdi>
                </p>
              ) : null}
              <div className={bar + ' justify-between pt-1'}>
                <p className="text-xs leading-5 text-muted">
                  {actions[item.action]} by{' '}
                  <bdi>
                    <Text value={item.actor} />
                  </bdi>{' '}
                  &middot; {formatTime(item.at)}
                  {item.evidence_owner ? (
                    <>
                      {' '}
                      &middot; Evidence owner:{' '}
                      <bdi>
                        <Text value={item.evidence_owner} />
                      </bdi>
                      {item.evidence_owner_active ? '' : ' (inactive)'}
                    </>
                  ) : null}
                  {item.reviewed_at ? <> &middot; Reviewed {formatTime(item.reviewed_at)}</> : null}
                  <span className="block">
                    {item.status === 'expired' ? 'Expired ' : 'Expires '}
                    {formatTime(item.expires_at)}
                    {item.next_due_at ? (
                      <> &middot; Next due {formatTime(item.next_due_at)}</>
                    ) : null}
                  </span>
                </p>
                {edit ? (
                  <div className={bar}>
                    <Button onClick={() => open({ kind: 'correct', row, item })}>Correct</Button>
                    {item.status !== 'expired' ? (
                      <Button onClick={() => open({ kind: 'expire', row, item })}>Expire</Button>
                    ) : null}
                    {item.status === 'pending' || item.status === 'approved' ? (
                      <Button
                        variant={item.status === 'pending' ? 'primary' : 'secondary'}
                        onClick={() => open({ kind: 'review', row, item })}
                      >
                        {item.status === 'pending' ? 'Review' : 'Request changes'}
                      </Button>
                    ) : null}
                  </div>
                ) : null}
              </div>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-sm text-muted">
          {edit
            ? 'Add an internal reference and a short explanation for review.'
            : 'No evidence has been submitted for this control.'}
        </p>
      )}
      {edit && row.evidence.length >= CONTROL_LIMIT ? (
        <p className="text-sm text-muted">
          All five references are in use. Choose Correct to replace one.
        </p>
      ) : null}
    </section>
  );
}
function download(packet: z.output<typeof controlPacket>, framework: string) {
  const url = URL.createObjectURL(
    new Blob([packet.json.text + '\n'], { type: 'application/json;charset=utf-8' })
  );
  try {
    const a = document.createElement('a');
    a.href = url;
    a.download =
      'controls-' +
      framework.toLowerCase().replace(/[^a-z0-9]+/g, '-') +
      '-' +
      packet.day +
      '.json';
    a.click();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }
}

export function ControlsScreen() {
  const { api, analytics } = useApp();
  const selection = saved.safeParse(JSON.parse(useHistoryState()));
  const framework = selection.success ? selection.data.framework : '';
  const expanded = selection.success ? selection.data.expanded : '';
  const serviceId = selection.success ? selection.data.service_id : '';
  const servicesRead = useLoad(
    () =>
      api
        .call('services.list', { filter: 'active', limit: 100 }, servicesSummarySchema)
        .catch(() => ({ items: [] })),
    'active-services'
  );
  const serviceOptions = servicesRead.data?.items ?? [];
  const selectedService = serviceOptions.find((s) => s.id === serviceId) ?? null;
  const loadKey = `${framework}|${serviceId}`;
  const read = useLoad(
    async () => ({
      loadKey,
      snapshot: await api.call(
        'controls.register',
        {
          ...(framework ? { framework } : {}),
          ...(serviceId ? { service_id: serviceId } : {}),
        },
        registerView
      ),
    }),
    loadKey
  );
  const [search, setSearch] = useState('');
  const [action, setAction] = useState<Action | null>(null);
  const [exporting, setExporting] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [message, setMessage] = useState('');
  const focus = useRef<HTMLElement | null>(null);
  const pendingFocus = useRef<z.output<typeof registerView> | null>(null);
  const data = !read.loading && read.data?.loadKey === loadKey ? read.data.snapshot : null;
  const change = (name: string, id: string, nextServiceId = serviceId) => {
    setMessage('');
    setProblem(null);
    navigate('/controls', {
      replace: true,
      state: { framework: name, expanded: id, service_id: nextServiceId },
    });
  };
  const open = (next: Action) => {
    setMessage('');
    setProblem(null);
    focus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setAction(next);
  };
  const close = () => {
    setAction(null);
    window.requestAnimationFrame(() => focus.current?.focus());
  };
  const complete = (status: string) => {
    setAction(null);
    setMessage(status);
    pendingFocus.current = data;
    read.reload();
  };
  useEffect(() => {
    if (!data || !pendingFocus.current || data === pendingFocus.current || action) return;
    const current = data.controls.find((r) => r.id === expanded);
    if (current && !matches(current, search)) {
      setSearch('');
      setMessage((previous) => (previous + ' Search cleared to show the updated control.').trim());
      return;
    }
    if (current) document.getElementById('control-' + current.id)?.focus({ preventScroll: true });
    pendingFocus.current = null;
  }, [data, expanded, action, search]);
  const exportCurrent = async () => {
    if (!data || exporting) return;
    setMessage('');
    setProblem(null);
    setExporting(true);
    try {
      const packet = await api.call(
        'controls.packet',
        {
          framework: data.framework,
          ...(serviceId ? { service_id: serviceId } : {}),
        },
        controlPacket
      );
      download(packet, data.framework);
    } catch (error) {
      setProblem(errorCodeOf(error));
    } finally {
      setExporting(false);
    }
  };
  const visible = data?.controls.filter((row) => matches(row, search)) ?? [];
  const approved =
    data?.controls.filter((row) => row.evidence.some((item) => item.status === 'approved'))
      .length ?? 0;
  const missing = data?.controls.filter((row) => !row.owner_active).length ?? 0;
  return (
    <div className="min-w-0 space-y-5">
      <ScreenHeader title="Control evidence">
        <Button
          onClick={() => {
            setMessage('');
            setProblem(null);
            if (read.error === 'invalid_input' && framework)
              navigate('/controls', { replace: true, state: {} });
            else read.reload();
          }}
          busy={read.loading}
          disabled={exporting}
          busyLabel="Loading..."
        >
          <ArrowClockwise size={16} aria-hidden />
          {read.error ? 'Retry' : 'Refresh'}
        </Button>
        <Button
          variant="primary"
          onClick={() => void exportCurrent()}
          busy={exporting}
          busyLabel="Preparing..."
          disabled={!data}
        >
          <DownloadSimple aria-hidden size={16} />
          Download packet
        </Button>
      </ScreenHeader>
      <p className="max-w-3xl text-sm leading-6 text-muted">
        {CONTROL_NOTE} See{' '}
        <Link to="/reports" className={link}>
          operations reports
        </Link>{' '}
        for related checks.
      </p>
      {read.error ? (
        <ErrorNotice
          code={read.error}
          surface="page"
          capability="controls.register"
          analytics={analytics}
        />
      ) : !data ? (
        <p role="status" className="text-sm text-muted">
          Loading controls...
        </p>
      ) : (
        <div className="min-w-0 space-y-5">
          <div className="flex flex-wrap items-end gap-3 print:hidden">
            <div className="min-w-44 flex-1">
              <Field label="Framework" htmlFor="control-framework">
                <select
                  id="control-framework"
                  className={INPUT}
                  value={data.framework}
                  disabled={exporting}
                  onChange={(e) => {
                    setSearch('');
                    change(e.target.value, '', serviceId);
                  }}
                >
                  {data.frameworks.map((f) => (
                    <option key={f}>{f}</option>
                  ))}
                </select>
              </Field>
            </div>
            <div className="min-w-44 flex-1">
              <Field label="Scope" htmlFor="control-scope">
                <select
                  id="control-scope"
                  className={INPUT}
                  value={serviceId}
                  disabled={exporting}
                  onChange={(e) => {
                    setSearch('');
                    change(framework, '', e.target.value);
                  }}
                >
                  <option value="">Installation-wide</option>
                  {serviceOptions.map((svc) => (
                    <option key={svc.id} value={svc.id}>
                      Service: {svc.name.text}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <div className="min-w-48 flex-[2]">
              <Field label="Search controls" htmlFor="control-search">
                <input
                  type="search"
                  className={INPUT + ' ph-no-capture'}
                  id="control-search"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  autoComplete="off"
                  maxLength={120}
                  placeholder="Control, owner or evidence reference"
                />
              </Field>
            </div>
            {search ? (
              <Button
                onClick={() => {
                  setSearch('');
                  document.getElementById('control-search')?.focus();
                }}
              >
                Clear search
              </Button>
            ) : null}
          </div>
          <div className="space-y-1">
            <p className="text-sm font-medium" role="status">
              Approved evidence on {approved} of {data.controls.length} controls &middot; {missing}{' '}
              without an active owner
            </p>
            <p className="text-xs leading-5 text-muted">
              Scope:{' '}
              {data.service_scope.mode === 'service' && data.service_scope.service_name ? (
                <>
                  Service{' '}
                  <bdi>
                    <Text value={data.service_scope.service_name} />
                  </bdi>
                </>
              ) : (
                'Installation-wide'
              )}{' '}
              &middot; As of {formatTime(data.as_of)}. The JSON packet includes every control in
              this framework for the selected scope, display names and review notes.
            </p>
            {!data.can_edit ? (
              <p className="text-sm text-muted">
                Read only. Administrators assign owners and review evidence.
              </p>
            ) : null}
          </div>
          {data.empty_scope_warning ? (
            <aside
              role="status"
              aria-label="Access-review scope warning"
              className="flex flex-wrap items-start justify-between gap-3 rounded-lg border border-line bg-surface p-3 text-xs leading-5"
            >
              <div className="min-w-0 flex-1 space-y-1">
                <p className="font-semibold text-accent">
                  Access-review scope warning: 0 active in-scope subjects
                </p>
                {data.scope_warnings.map((warning) => (
                  <p key={warning} className="text-muted">
                    {warning}
                  </p>
                ))}
              </div>
              <Link to="/governance" className={link + ' shrink-0 text-xs'}>
                Open access reviews
              </Link>
            </aside>
          ) : null}
          {message ? (
            <p role="status" className="text-sm font-medium text-success">
              {message}
            </p>
          ) : null}
          {problem ? (
            <ErrorNotice
              code={problem}
              surface="page"
              capability="controls.packet"
              analytics={analytics}
            />
          ) : null}
          {visible.length ? (
            <ul className="ph-no-capture min-w-0 divide-y divide-line overflow-hidden rounded-xl border border-line bg-surface">
              {visible.map((row) => {
                const selected = row.id === expanded;
                const Arrow = selected ? CaretDown : CaretRight;
                return (
                  <li key={row.id}>
                    <button
                      type="button"
                      id={'control-' + row.id}
                      className={
                        'flex w-full items-center gap-3 px-4 py-4 text-left text-sm focus-visible:outline-offset-[-3px] hover:bg-sunken ' +
                        (selected ? 'bg-accent-soft' : '')
                      }
                      aria-expanded={selected}
                      onClick={() => change(framework, selected ? '' : row.id)}
                    >
                      <Arrow size={16} className="shrink-0 text-muted" aria-hidden />
                      <span className="grid min-w-0 flex-1 items-center gap-1 [overflow-wrap:anywhere] xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_minmax(0,1.2fr)] xl:gap-4">
                        <span className="min-w-0 font-semibold">
                          <span className="mb-1 block font-mono text-xs text-accent">{row.id}</span>
                          {row.title}
                        </span>
                        <span className="text-sm text-muted">
                          {row.owner ? (
                            <>
                              <bdi>
                                <Text value={row.owner} />
                              </bdi>
                              {row.owner_active ? '' : ' (inactive)'}
                            </>
                          ) : (
                            'Unassigned'
                          )}
                        </span>
                        <Status row={row} />
                      </span>
                    </button>
                    {selected ? <Details row={row} edit={data.can_edit} open={open} /> : null}
                  </li>
                );
              })}
            </ul>
          ) : (
            <p
              role="status"
              className="rounded-xl border border-line bg-surface p-6 text-center text-sm text-muted"
            >
              No controls match this search.
            </p>
          )}
          {action ? (
            <ControlDialog action={action} data={data} close={close} complete={complete} />
          ) : null}
        </div>
      )}
      <FrameworkCoveragePanel
        serviceId={serviceId || null}
        serviceName={selectedService?.name.text ?? data?.service_scope.service_name?.text ?? null}
      />
    </div>
  );
}

import {
  Archive,
  ArrowClockwise,
  CaretDown,
  CaretUp,
  CheckCircle,
  GitBranch,
  MagnifyingGlass,
  PencilSimple,
  Plus,
  Receipt,
  SquaresFour,
  WarningCircle,
} from '@phosphor-icons/react';
import './services.css';
import { useEffect, useRef, useState } from 'react';
import {
  serviceMappingPreview,
  servicePage,
  serviceWorkspace,
  type ServiceEntry,
  type ServiceMappingPreview,
  type ServiceMappingPreviewItem,
  type ServiceWorkspace,
} from '@panoptes/core/services';
import { getInstallationIdentity } from '../brand-mark.js';
import { shortCommit } from '../format.js';
import { useLoad } from '../load.js';
import { navigate } from '../navigation.js';
import { Button, Field, INPUT, Link, Pager, ScreenHeader, useApp } from '../ui.js';
import { formats } from './intake-model.js';
import { ReceiptDialog } from './intake-receipt.js';
import { copyTextSafely, StatusPill } from './parity-ui.js';
import { capital, ServiceEditor, type ServiceSaved, type ServiceTask } from './services-editor.js';
import { actionLink, column, ErrorLine, hint, useRows } from './workflow-ui.js';

type Controls = {
  admin: boolean;
  edit: (task: ServiceTask) => void;
  receipt: (id: string) => void;
};
const filters = {
  active: 'Active services',
  attention: 'Needs review',
  overdue: 'Past due',
  urgent: 'High or critical',
  archived: 'Archived',
};
const evidence = {
  recent: 'Recent issue report',
  partial: 'Latest issue report skipped entries',
  missing: 'No issue report',
  empty: 'Latest issue report was empty',
  stale: 'Issue report over seven days old',
};
const timestamp = new Intl.DateTimeFormat('en-GB', {
  day: 'numeric',
  month: 'short',
  year: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  timeZone: 'UTC',
  timeZoneName: 'short',
});

function ReportTime({ at }: { at: string }) {
  return <time dateTime={at}>{timestamp.format(new Date(at))}</time>;
}

function Counts({ row }: { row: ServiceWorkspace | ServiceEntry }) {
  return (
    <dl className="catalog-counts" aria-label="Active findings and their subsets">
      {(
        [
          ['Active findings', row.active, 'total'],
          ['High or critical', row.urgent, 'urgent'],
          ['Past due', row.overdue, 'overdue'],
          ['Unassigned', row.unassigned, 'unassigned'],
        ] as const
      ).map(([name, count, key]) => (
        <div key={key} data-count={key} data-present={count > 0}>
          <dt>{name}</dt>
          <dd>{count.toLocaleString()}</dd>
        </div>
      ))}
    </dl>
  );
}

function WorkspaceRows({ service, controls }: { service?: ServiceEntry; controls: Controls }) {
  const [q, setQuery] = useState('');
  const list = useRows(
    'services.workspaces',
    { ...(service ? { service_id: service.id } : {}), q: q.trim() },
    serviceWorkspace
  );
  const input = service ? 'catalog-linked' : 'catalog-available';
  return (
    <section
      id={service ? 'catalog-details-' + service.id : undefined}
      className="service-fold"
      aria-label={service ? 'Linked workspaces' : 'Unassigned workspaces'}
    >
      <div className="catalog-filters">
        <Field htmlFor={input} label="Filter by repository or workspace">
          <div className="catalog-search">
            <MagnifyingGlass size={16} aria-hidden />
            <input
              className={INPUT}
              id={input}
              type="search"
              maxLength={420}
              autoComplete="off"
              value={q}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
        </Field>
      </div>
      {list.state}
      {list.empty ? (
        <div className="catalog-empty" role="status">
          <p>
            {q.trim()
              ? 'No workspaces match this filter.'
              : service
                ? 'This service has no workspaces.'
                : 'No unassigned workspaces.'}
          </p>
          {!service && !q.trim() ? (
            <Link className={actionLink} to="/intake">
              Import a CI report
            </Link>
          ) : null}
        </div>
      ) : null}
      {list.items.length ? (
        <ul className="catalog-list ph-no-capture" aria-busy={list.busy}>
          {list.items.map((workspace) => {
            const {
              repository,
              workspace: path,
              report_id,
              issues_at,
              evidence: status,
            } = workspace;
            const state = { repo: repository.text, workspace: path.text };
            return (
              <li key={report_id} className="catalog-row">
                <div className="catalog-overview">
                  <div className="catalog-profile">
                    <h3>
                      <bdi>{state.workspace === '.' ? 'Repository root' : state.workspace}</bdi>
                    </h3>
                    <p className="catalog-path">
                      <bdi>{state.repo}</bdi>
                    </p>
                    <p className="catalog-revision">
                      <GitBranch aria-hidden size={16} />
                      <bdi>{workspace.branch.text}</bdi>
                      <code title={workspace.commit_sha.text}>
                        {shortCommit(workspace.commit_sha.text)}
                      </code>
                    </p>
                  </div>
                  <div className="catalog-status">
                    <p className="catalog-state" data-attention={status !== 'recent'}>
                      {status === 'recent' ? (
                        <CheckCircle size={16} aria-hidden />
                      ) : (
                        <WarningCircle size={16} aria-hidden />
                      )}
                      <span>{evidence[status]}</span>
                    </p>
                    <p>Latest receipt &middot; {formats[workspace.format]}</p>
                    <ReportTime at={workspace.reported_at} />
                    {issues_at && issues_at !== workspace.reported_at ? (
                      <p>
                        Issue report <ReportTime at={issues_at} />
                      </p>
                    ) : null}
                  </div>
                  <Counts row={workspace} />
                </div>
                <div className="catalog-actions">
                  <Button onClick={() => navigate('/findings', { state })}>View findings</Button>
                  {workspace.overdue ? (
                    <Button
                      variant="quiet"
                      onClick={() =>
                        navigate('/findings', { state: { ...state, overdue: 'true' } })
                      }
                    >
                      View past due
                    </Button>
                  ) : null}
                  <Button variant="quiet" onClick={() => controls.receipt(report_id)}>
                    <Receipt aria-hidden size={16} /> Latest receipt
                  </Button>
                  <Button variant="quiet" onClick={() => navigate('/intake', { state })}>
                    CI history
                  </Button>
                  {controls.admin ? (
                    <div className="catalog-edit">
                      <Button
                        variant={service ? 'quiet' : 'secondary'}
                        onClick={() =>
                          controls.edit(
                            service
                              ? { kind: 'remove', service, workspace }
                              : { kind: 'assign', workspace }
                          )
                        }
                      >
                        {service ? 'Remove workspace' : 'Assign workspace'}
                      </Button>
                    </div>
                  ) : null}
                </div>
              </li>
            );
          })}
        </ul>
      ) : null}
      {list.pager}
    </section>
  );
}

function ServiceRow({
  service,
  controls,
  expanded,
  toggle,
}: {
  service: ServiceEntry;
  controls: Controls;
  expanded: boolean;
  toggle: () => void;
}) {
  const {
    owner,
    owner_active: active,
    archived_at: archived,
    last_report_id: receipt,
    workspace_count: count,
    coverage_gaps: gaps,
  } = service;
  return (
    <li className="catalog-row ph-no-capture" data-expanded={expanded && count > 0}>
      <div className="catalog-overview">
        <div className="catalog-profile">
          <h2>
            <bdi>{service.name.text}</bdi>
          </h2>
          <p className="catalog-owner">
            Owned by <bdi>{owner.name.text}</bdi> &middot; {capital(owner.role)}
            {!active ? <strong className="text-danger"> &middot; Inactive owner</strong> : null}
          </p>
          <p className="catalog-labels">
            <span>
              Criticality <strong>{capital(service.criticality)}</strong>
            </span>
            <span>
              Data <strong>{capital(service.sensitivity)}</strong>
            </span>
          </p>
        </div>
        {archived ? (
          <>
            <div className="catalog-status">
              <p className="catalog-state">
                <Archive size={16} aria-hidden /> Archived
              </p>
              <ReportTime at={archived} />
            </div>
            {controls.admin ? (
              <div className="catalog-edit">
                <Button onClick={() => controls.edit({ kind: 'restore', service })}>
                  Restore service
                </Button>
              </div>
            ) : null}
          </>
        ) : (
          <>
            <div className="catalog-status">
              <p className="catalog-state" data-attention={service.needs_review}>
                {service.needs_review ? (
                  <>
                    <WarningCircle aria-hidden size={16} /> Needs review
                  </>
                ) : (
                  <>
                    <CheckCircle aria-hidden size={16} /> Recent issue reports
                  </>
                )}
              </p>
              <p>
                {count === 0
                  ? 'No workspaces'
                  : count === 1
                    ? '1 workspace'
                    : count.toLocaleString() + ' workspaces'}
                {gaps ? (
                  gaps === 1 ? (
                    <> &middot; 1 evidence gap</>
                  ) : (
                    <> &middot; {gaps.toLocaleString()} evidence gaps</>
                  )
                ) : null}
              </p>
              {service.last_report_at ? (
                <p>
                  Last report <ReportTime at={service.last_report_at} />
                </p>
              ) : null}
            </div>
            {count ? (
              <Counts row={service} />
            ) : (
              <p className="catalog-missing">
                {controls.admin && active
                  ? 'Add a workspace to see its findings.'
                  : 'No reports linked to this service.'}
              </p>
            )}
          </>
        )}
      </div>
      {!archived && (count || receipt || controls.admin) ? (
        <div className="catalog-actions">
          {count ? (
            <Button
              aria-expanded={expanded}
              aria-controls={expanded ? 'catalog-details-' + service.id : undefined}
              onClick={toggle}
            >
              {expanded ? <CaretUp aria-hidden size={16} /> : <CaretDown aria-hidden size={16} />}
              {expanded ? 'Hide workspaces' : 'View workspaces'}
            </Button>
          ) : null}
          {receipt ? (
            <Button variant="quiet" onClick={() => controls.receipt(receipt)}>
              <Receipt aria-hidden size={16} /> Latest receipt
            </Button>
          ) : null}
          {controls.admin ? (
            <div className="catalog-edit">
              {active ? (
                <Button
                  variant={count ? 'quiet' : 'secondary'}
                  onClick={() => controls.edit({ kind: 'add', service })}
                >
                  <Plus aria-hidden size={16} />
                  Add workspace
                </Button>
              ) : null}
              <Button variant="quiet" onClick={() => controls.edit({ kind: 'edit', service })}>
                <PencilSimple aria-hidden size={16} /> Edit service
              </Button>
              <Button variant="quiet" onClick={() => controls.edit({ kind: 'archive', service })}>
                <Archive aria-hidden size={16} /> Archive
              </Button>
            </div>
          ) : null}
        </div>
      ) : null}
      {expanded && count > 0 ? <WorkspaceRows service={service} controls={controls} /> : null}
    </li>
  );
}
export function previewToServiceWorkspace(
  item: ServiceMappingPreviewItem
): ServiceWorkspace | null {
  if (
    !item.can_register_with_workspace ||
    !item.latest_report_id ||
    !item.reported_at ||
    !item.branch ||
    !item.commit_sha ||
    !item.format ||
    !item.evidence
  ) {
    return null;
  }
  return {
    repository: item.repository,
    workspace: item.workspace,
    active: item.active,
    urgent: item.urgent,
    overdue: item.overdue,
    unassigned: item.unassigned,
    report_id: item.latest_report_id,
    reported_at: item.reported_at,
    branch: item.branch,
    commit_sha: item.commit_sha,
    format: item.format,
    evidence: item.evidence,
    issues_at: item.issues_at,
  };
}

export function buildViewerMappingRequestText(
  items: readonly ServiceMappingPreviewItem[],
  installationLabel?: string
): string {
  const lines: string[] = [
    'Service mapping request (Panoptes /services)',
    ...(installationLabel ? ['Installation: ' + installationLabel] : []),
    '',
    'Discovered unmapped repositories / workspaces reporting active security data:',
  ];
  for (const item of items) {
    const wsLabel = item.workspace.text === '.' ? 'Repository root (.)' : item.workspace.text;
    const sourceNote =
      item.source === 'intake_report'
        ? 'CI intake receipt'
        : 'Active findings (import CI receipt to attach)';
    lines.push(
      '- ' +
        item.repository.text +
        ' / ' +
        wsLabel +
        ' -> suggested service "' +
        item.suggested_service_name.text +
        '" (' +
        String(item.active) +
        ' active, ' +
        String(item.urgent) +
        ' high/critical, ' +
        String(item.overdue) +
        ' overdue; ' +
        sourceNote +
        ')'
    );
  }
  lines.push(
    '',
    'Administrator steps:',
    '1. Open /services in this Panoptes installation.',
    '2. For each workspace above, choose "Create service & map workspace" (or Register service -> select an active owner -> attach the repository/workspace).',
    '3. For findings-only repositories without a CI receipt yet, import a CI report in /intake so the workspace can be linked.'
  );
  return lines.join('\n');
}

function GuidedMappingPreview({
  preview,
  admin,
  onCreate,
}: {
  preview: ServiceMappingPreview;
  admin: boolean;
  onCreate: (item: ServiceMappingPreviewItem) => void;
}) {
  const [copyStatus, setCopyStatus] = useState('');
  const installation = getInstallationIdentity();
  const requestText = buildViewerMappingRequestText(preview.items, installation.summary);

  async function copyRequest() {
    const outcome = await copyTextSafely(requestText);
    setCopyStatus(
      outcome === 'unavailable'
        ? 'Clipboard unavailable. Select and copy the request text below.'
        : 'Copied mapping request to clipboard.'
    );
  }

  return (
    <section className="catalog-preview" aria-label="Guided service mapping preview">
      <div className="catalog-preview-head">
        <div className="flex flex-col gap-1">
          <div className="flex flex-wrap items-center gap-2">
            <h2>Guided service mapping preview</h2>
            <StatusPill tone="warn">
              {preview.unmapped_workspaces.toLocaleString()} unmapped{' '}
              {preview.unmapped_workspaces === 1 ? 'workspace' : 'workspaces'}
            </StatusPill>
            <StatusPill tone="neutral">
              {preview.unmapped_active_findings.toLocaleString()} active{' '}
              {preview.unmapped_active_findings === 1 ? 'finding' : 'findings'}
            </StatusPill>
          </div>
          <p className="text-sm text-muted">
            No services are registered yet, but these repositories and workspaces are already
            reporting findings or CI intake receipts.
          </p>
        </div>
      </div>
      <ul
        className="catalog-preview-list ph-no-capture"
        aria-label="Discovered unmapped workspaces"
      >
        {preview.items.map((item) => {
          const wsText = item.workspace.text === '.' ? 'Repository root (.)' : item.workspace.text;
          const key = item.repository.text + '::' + item.workspace.text;
          return (
            <li key={key} className="catalog-preview-row">
              <div className="min-w-0">
                <p className="catalog-preview-name">
                  <bdi>{item.suggested_service_name.text}</bdi>
                </p>
                <p className="catalog-path">
                  <bdi>{item.repository.text}</bdi> / <bdi>{wsText}</bdi>
                </p>
                <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted">
                  <StatusPill tone={item.source === 'intake_report' ? 'signal' : 'neutral'}>
                    {item.source === 'intake_report' ? 'CI intake receipt' : 'Findings asset'}
                  </StatusPill>
                  <span>
                    <strong>{item.active.toLocaleString()}</strong> active
                  </span>
                  {item.urgent > 0 ? (
                    <span>
                      <strong>{item.urgent.toLocaleString()}</strong> high/critical
                    </span>
                  ) : null}
                  {item.overdue > 0 ? (
                    <span className="text-danger">
                      <strong>{item.overdue.toLocaleString()}</strong> overdue
                    </span>
                  ) : null}
                </div>
              </div>
              {admin ? (
                <div className="catalog-preview-actions">
                  <Button variant="primary" onClick={() => onCreate(item)}>
                    <Plus aria-hidden size={16} />
                    {item.can_register_with_workspace
                      ? 'Create service & map workspace'
                      : 'Register service'}
                  </Button>
                </div>
              ) : null}
            </li>
          );
        })}
      </ul>
      {!admin ? (
        <div className="catalog-viewer-request" aria-label="Viewer service mapping request">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-ink">Request service mapping</h3>
              <p className="text-xs text-muted">
                Read-only accounts cannot create services or attach workspaces. Share this
                structured mapping request with an administrator.
              </p>
            </div>
            <Button variant="secondary" onClick={() => void copyRequest()}>
              Copy mapping request
            </Button>
          </div>
          {copyStatus ? (
            <p role="status" className="text-xs text-success">
              {copyStatus}
            </p>
          ) : null}
          <pre className="catalog-request-pre ph-no-capture">{requestText}</pre>
        </div>
      ) : null}
    </section>
  );
}

export function ServicesScreen() {
  const { account, api } = useApp();
  const admin = account.role === 'admin';
  const [available, setAvailable] = useState(false);
  const [filter, setFilter] = useState('active');
  const [query, setQuery] = useState('');
  const [pages, setPages] = useState<string[]>([]);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [dialog, setDialog] = useState<ServiceTask | null>(null);
  const [message, setMessage] = useState('');
  const [round, setRound] = useState(0);
  const [receipt, setReceipt] = useState<string | null>(null);
  const opener = useRef<Element | null>(null);
  const notice = useRef<HTMLParagraphElement>(null);
  const input = { filter, q: query.trim(), limit: 8, cursor: pages.at(-1) };
  const key = JSON.stringify(input);
  const list = useLoad(
    async () => ({
      key,
      values: await api.call('services.list', input, servicePage),
      loaded: new Date().toISOString(),
    }),
    key
  );
  const mappingPreview = useLoad(
    () => api.call('services.mapping_preview', { limit: 25 }, serviceMappingPreview),
    'services-mapping-preview-' + String(round)
  );
  const data = list.data?.key === key && !(message && list.loading) ? list.data.values : null;
  const preview = mappingPreview.data ?? null;
  const next = data?.next_cursor;
  const busy = list.loading || (!list.error && !data);
  const controls = {
    admin,
    receipt: setReceipt,
    edit: (task: ServiceTask) => {
      opener.current = document.activeElement;
      setDialog(task);
    },
  };
  useEffect(() => {
    if (message) notice.current?.focus();
  }, [message]);
  function reset() {
    setPages([]);
    setExpanded(null);
    setMessage('');
  }
  function refresh() {
    reset();
    list.reload();
    mappingPreview.reload();
    setRound((n) => n + 1);
  }
  function cancel() {
    const button = opener.current;
    setDialog(null);
    if (button instanceof HTMLElement) requestAnimationFrame(() => button.focus());
  }
  function saved({ id, name, message: note, archived }: ServiceSaved) {
    setDialog(null);
    refresh();
    setAvailable(false);
    setFilter(archived ? 'archived' : 'active');
    setQuery(name);
    setExpanded(archived ? null : id);
    setMessage(note);
  }
  const filtered = query !== '' || filter !== 'active';
  return (
    <div className={column + ' catalog'}>
      <ScreenHeader title="Services">
        <Button onClick={refresh} busy={busy}>
          <ArrowClockwise aria-hidden size={16} />
          Refresh
        </Button>
        {admin ? (
          <Button variant="primary" onClick={() => controls.edit({ kind: 'register' })}>
            <Plus aria-hidden size={16} /> Register service
          </Button>
        ) : null}
      </ScreenHeader>
      {!admin ? (
        <p className={hint}>Administrators manage service owners and workspace assignments.</p>
      ) : null}
      <div className="catalog-toolbar">
        <div className="catalog-views option-track" role="group" aria-label="Service views">
          <button
            type="button"
            aria-pressed={!available}
            onClick={() => {
              reset();
              setAvailable(false);
            }}
          >
            <SquaresFour aria-hidden size={16} /> Service catalog
          </button>
          <button
            type="button"
            aria-pressed={available}
            onClick={() => {
              reset();
              setAvailable(true);
            }}
          >
            <GitBranch aria-hidden size={16} />
            <span>
              Unassigned workspaces{data ? ' (' + data.available.toLocaleString() + ')' : ''}
            </span>
          </button>
        </div>
        {data ? (
          <div
            className="catalog-rollup"
            role="group"
            aria-label="Catalog totals across all filters"
          >
            <span>
              Active services <strong>{data.registered.toLocaleString()}</strong>
            </span>
            <span>
              Needs review <strong>{data.attention.toLocaleString()}</strong>
            </span>
            <span>
              Imported workspaces <strong>{data.workspaces.toLocaleString()}</strong>
            </span>
          </div>
        ) : null}
      </div>
      {message ? (
        <p className="catalog-notice" role="status" ref={notice} tabIndex={-1}>
          <CheckCircle size={16} aria-hidden /> {message}
        </p>
      ) : null}
      {list.error ? <ErrorLine error={list.error} retry={list.reload} /> : null}
      {busy ? (
        <p role="status" className={hint}>
          {data && list.data ? (
            <>
              Refreshing services. Last updated <ReportTime at={list.data.loaded} />
            </>
          ) : (
            'Loading services...'
          )}
        </p>
      ) : null}
      <div className="catalog-panel">
        {available ? (
          <WorkspaceRows controls={controls} key={round} />
        ) : (
          <>
            <div className="catalog-filters">
              <Field htmlFor="service-search" label="Service, owner, repository or workspace">
                <div className="catalog-search">
                  <MagnifyingGlass size={16} aria-hidden />
                  <input
                    className={INPUT}
                    id="service-search"
                    type="search"
                    maxLength={420}
                    autoComplete="off"
                    value={query}
                    onChange={(e) => {
                      reset();
                      setQuery(e.target.value);
                    }}
                  />
                </div>
              </Field>
              <Field htmlFor="service-show" label="Show">
                <select
                  className={INPUT}
                  id="service-show"
                  value={filter}
                  onChange={(e) => {
                    reset();
                    setFilter(e.target.value);
                  }}
                >
                  {Object.entries(filters).map(([value, label]) => (
                    <option key={value} value={value}>
                      {label}
                    </option>
                  ))}
                </select>
              </Field>
              <Button
                disabled={!filtered}
                onClick={() => {
                  reset();
                  setFilter('active');
                  setQuery('');
                }}
              >
                Clear filters
              </Button>
            </div>
            {data?.items.length ? (
              <ul className="catalog-list" aria-label="Services" aria-busy={busy}>
                {data.items.map((service) => (
                  <ServiceRow
                    service={service}
                    key={service.id}
                    controls={controls}
                    expanded={expanded === service.id}
                    toggle={() => setExpanded(expanded === service.id ? null : service.id)}
                  />
                ))}
              </ul>
            ) : data ? (
              filtered || pages.length ? (
                <div className="catalog-empty" role="status">
                  <p>No services match these filters.</p>
                </div>
              ) : preview && preview.items.length > 0 ? (
                <GuidedMappingPreview
                  preview={preview}
                  admin={admin}
                  onCreate={(item) => {
                    const ws = previewToServiceWorkspace(item);
                    controls.edit({
                      kind: 'register',
                      suggestedName: item.suggested_service_name.text,
                      ...(ws ? { workspace: ws } : {}),
                    });
                  }}
                />
              ) : (
                <div className="catalog-empty" role="status">
                  <h2>No services yet</h2>
                  <p>
                    {admin
                      ? data.available
                        ? 'Choose Unassigned workspaces to connect a reported folder to a new service.'
                        : 'Register a service and choose its owner. Import a report to assign its workspace.'
                      : 'An administrator can register services and assign their workspaces.'}
                  </p>
                  <Link className={actionLink} to="/intake">
                    Import a CI report
                  </Link>
                </div>
              )
            ) : busy ? (
              <div className="catalog-placeholder" aria-hidden />
            ) : null}
            {data ? (
              <Pager
                busy={busy}
                canNext={!!next}
                canPrevious={pages.length > 0}
                onPrevious={() => {
                  setExpanded(null);
                  setPages((p) => p.slice(0, -1));
                }}
                onNext={() => {
                  if (next) {
                    setExpanded(null);
                    setPages((p) => [...p, next]);
                  }
                }}
              />
            ) : null}
          </>
        )}
      </div>
      {dialog && admin ? (
        <ServiceEditor
          key={
            dialog.kind +
            ('suggestedName' in dialog && dialog.suggestedName ? ':' + dialog.suggestedName : '') +
            ('workspace' in dialog && dialog.workspace ? ':' + dialog.workspace.report_id : '')
          }
          task={dialog}
          cancel={cancel}
          saved={saved}
          created={(workspace) => setDialog({ kind: 'register', workspace })}
        />
      ) : null}
      <ReceiptDialog id={receipt} onClose={() => setReceipt(null)} />
    </div>
  );
}

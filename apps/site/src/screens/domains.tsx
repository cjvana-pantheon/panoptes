// Domains & hosts (domains.list/add/remove, hosts.discovered/dismiss, scans.launch surface).
// Manage watched external domains for TLS/header/CSP checks and triage discovered hostnames.
import { ArrowClockwise, Play, Plus, Trash, XCircle } from '@phosphor-icons/react';
import { type FormEvent, type ReactNode, useId, useState } from 'react';
import { z } from 'zod';
import { label } from '../enums.js';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import {
  Button,
  DataCell,
  Dialog,
  ErrorNotice,
  Field,
  INPUT,
  ScreenHeader,
  TD,
  TH,
  TableFrame,
  TableState,
  Text,
  useApp,
} from '../ui.js';
import { outside, useAction } from './workflow-ui.js';
import { KpiStrip, StatusPill, kpi, safeJsonParse } from './parity-ui.js';
import { isValidDomainName, normalizeDomainInput } from './form-validation.js';
import './parity.css';

const domainSchema = z.object({
  id: z.guid(),
  name: z.string(),
  added_by_kind: z.string(),
  created_at: z.string(),
  check_state: outside,
  open_findings: z.record(z.string(), z.unknown()),
});

const hostSchema = z.object({
  name: outside,
  parent: z.string(),
  sources: outside,
  first_seen_at: z.string(),
  last_seen_at: z.string(),
  resolved_at: z.string().nullable(),
  resolution: z.string().nullable(),
  not_run_class: z.string().nullable(),
  addresses: outside,
  dismissed_reason: outside.nullable(),
  dismissed_at: z.string().nullable(),
  watched: z.boolean(),
});

export const NON_CHECKABLE_DOMAIN_REASON =
  'Reserved or local domain names cannot be scanned externally';

/** Guards external scan/watch actions for legacy or reserved domain rows. */
export function domainActionGuard(name: string): { allowed: boolean; title?: string } {
  return isValidDomainName(name)
    ? { allowed: true }
    : { allowed: false, title: NON_CHECKABLE_DOMAIN_REASON };
}

function summarizeCheckState(raw: string): string {
  const parsed = safeJsonParse(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return 'Not checked yet';
  const obj = parsed as Record<string, unknown>;
  const parts: string[] = [];
  if (typeof obj.status === 'number') parts.push(`HTTP ${obj.status}`);
  if (typeof obj.checked_at === 'string') parts.push(formatTime(obj.checked_at));
  if (typeof obj.outcome === 'string' && parts.length === 0) parts.push(label(obj.outcome));
  return parts.length > 0 ? parts.join(' / ') : 'Not checked yet';
}

function openFindingCount(counts: Record<string, unknown>): number {
  let total = 0;
  for (const v of Object.values(counts)) if (typeof v === 'number') total += v;
  return total;
}

export function DomainsScreen(): ReactNode {
  const { api, account, analytics } = useApp();
  const isAdmin = account.role === 'admin';
  const [view, setView] = useState<'domains' | 'hosts'>('domains');
  const [newDomain, setNewDomain] = useState('');
  const [domainError, setDomainError] = useState('');
  const [removeTarget, setRemoveTarget] = useState<string | null>(null);
  const [dismissHost, setDismissHost] = useState<string | null>(null);
  const [dismissReason, setDismissReason] = useState('');
  const [dismissError, setDismissError] = useState('');
  const domainId = useId();
  const reasonId = useId();
  const action = useAction();
  const removeAction = useAction();
  const dismissAction = useAction();

  const domains = useLoad(
    () => api.call('domains.list', {}, z.object({ items: z.array(domainSchema) })),
    account.id
  );
  const hosts = useLoad(
    () => api.call('hosts.discovered', {}, z.object({ items: z.array(hostSchema) })),
    account.id
  );

  const domainItems = domains.data?.items ?? [];
  const hostItems = hosts.data?.items ?? [];
  const domainCount = kpi(domains.data !== null, domainItems.length);
  const hostCount = kpi(hosts.data !== null, hostItems.length);
  const unwatchedHosts = hostItems.filter((h) => !h.watched && !h.dismissed_at).length;

  function addDomain(event: FormEvent): void {
    event.preventDefault();
    setDomainError('');
    const name = normalizeDomainInput(newDomain);
    if (!name) {
      setDomainError('Enter a domain name such as app.example.com.');
      return;
    }
    if (!isValidDomainName(name)) {
      setDomainError(
        'Enter a public hostname with a valid domain suffix (no IP addresses, spaces, or local/reserved domains).'
      );
      return;
    }
    action.run(async () => {
      await api.call(
        'domains.add',
        { name },
        z.object({ name: z.string(), created: z.boolean(), check_job: z.guid() })
      );
      setNewDomain('');
      setDomainError('');
      domains.reload();
      hosts.reload();
      return `Watching ${name} and queued a surface check.`;
    });
  }

  function openRemoveDialog(name: string): void {
    removeAction.reset();
    setRemoveTarget(name);
  }

  function closeRemoveDialog(): void {
    if (removeAction.busy) return;
    removeAction.reset();
    setRemoveTarget(null);
  }

  function openDismissDialog(name: string): void {
    dismissAction.reset();
    setDismissError('');
    setDismissHost(name);
    setDismissReason('');
  }

  function closeDismissDialog(): void {
    if (dismissAction.busy) return;
    dismissAction.reset();
    setDismissHost(null);
  }

  function removeDomain(name: string): void {
    removeAction.run(async () => {
      await api.call('domains.remove', { name }, z.object({ name: z.string() }));
      setRemoveTarget(null);
      domains.reload();
      hosts.reload();
      action.announce(`Removed ${name}.`);
    });
  }

  function checkDomain(name: string): void {
    if (!isValidDomainName(name)) return;
    action.run(async () => {
      await api.call(
        'scans.launch',
        { kind: 'surface', domain: name },
        z.object({ repos: z.int(), jobs: z.array(z.unknown()) })
      );
      return `Queued surface check for ${name}.`;
    });
  }

  function submitDismiss(event: FormEvent): void {
    event.preventDefault();
    if (!dismissHost) return;
    const reason = dismissReason.trim();
    if (!reason) {
      setDismissError('Enter a short reason before dismissing this host.');
      return;
    }
    setDismissError('');
    const target = dismissHost;
    dismissAction.run(async () => {
      await api.call(
        'hosts.dismiss',
        { name: target, reason },
        z.object({ name: z.string(), dismissed: z.boolean() })
      );
      setDismissHost(null);
      setDismissReason('');
      hosts.reload();
      action.announce(`Dismissed ${target}.`);
    });
  }

  return (
    <div className="parity-page">
      <ScreenHeader title="Domains & hosts">
        <Button
          onClick={() => {
            domains.reload();
            hosts.reload();
          }}
          busy={domains.loading || hosts.loading}
        >
          <ArrowClockwise size={16} aria-hidden="true" />
          Refresh
        </Button>
      </ScreenHeader>

      {action.feedback}

      <KpiStrip
        label="External surface summary"
        items={[
          { term: 'Watched domains', ...domainCount },
          { term: 'Discovered hosts', ...hostCount },
          {
            term: 'Needs triage',
            ...kpi(hosts.data !== null, unwatchedHosts, unwatchedHosts > 0 ? 'warn' : 'neutral'),
          },
          {
            term: 'Open findings',
            ...kpi(
              domains.data !== null,
              domainItems.reduce((sum, d) => sum + openFindingCount(d.open_findings), 0)
            ),
          },
        ]}
      />

      <div className="parity-segments" role="group" aria-label="Domains views">
        <button type="button" aria-pressed={view === 'domains'} onClick={() => setView('domains')}>
          Watched domains ({domainCount.value})
        </button>
        <button type="button" aria-pressed={view === 'hosts'} onClick={() => setView('hosts')}>
          Discovered hosts ({hostCount.value})
        </button>
      </div>

      {view === 'domains' ? (
        <section className="parity-panel" aria-label="Watched domains">
          {isAdmin ? (
            <form className="flex flex-col gap-2" onSubmit={addDomain}>
              <div className="parity-filters">
                <div className="parity-field-wide">
                  <Field
                    label="Add watched domain"
                    htmlFor={domainId}
                    hint="Lowercase public hostname (optional https:// prefix is stripped automatically)"
                  >
                    <input
                      id={domainId}
                      className={INPUT + ' ph-no-capture'}
                      placeholder="app.example.com"
                      autoComplete="url"
                      value={newDomain}
                      aria-invalid={domainError !== ''}
                      onChange={(e) => {
                        setNewDomain(e.target.value);
                        if (domainError) setDomainError('');
                      }}
                    />
                  </Field>
                </div>
                <Button
                  type="submit"
                  variant="primary"
                  busy={action.busy}
                  disabled={!newDomain.trim()}
                >
                  <Plus size={16} aria-hidden="true" />
                  Add domain
                </Button>
              </div>
              {domainError ? (
                <p role="alert" className="text-sm text-danger">
                  {domainError}
                </p>
              ) : null}
            </form>
          ) : null}

          <TableFrame label="Watched domains">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Domain
                </th>
                <th scope="col" className={TH}>
                  Last check
                </th>
                <th scope="col" className={TH}>
                  Open findings
                </th>
                <th scope="col" className={TH}>
                  Added
                </th>
                {isAdmin ? (
                  <th scope="col" className={TH}>
                    Actions
                  </th>
                ) : null}
              </tr>
            </thead>
            <tbody className="ph-no-capture">
              <TableState
                columns={isAdmin ? 5 : 4}
                loading={domains.loading && domains.data === null}
                error={
                  domains.error ? (
                    <ErrorNotice
                      code={domains.error}
                      surface="page"
                      capability="domains.list"
                      analytics={analytics}
                    />
                  ) : null
                }
                empty={!domains.loading && domainItems.length === 0}
                emptyText="No domains are watched yet. Add a domain to monitor TLS, security headers and CSP."
              />
              {domainItems.map((d) => {
                const count = openFindingCount(d.open_findings);
                const checkGuard = domainActionGuard(d.name);
                return (
                  <tr key={d.id}>
                    <DataCell label="Domain" className={TD + ' font-mono text-xs font-medium'}>
                      {d.name}
                    </DataCell>
                    <DataCell label="Last check" className={TD + ' text-xs text-muted'}>
                      {summarizeCheckState(d.check_state.text)}
                    </DataCell>
                    <DataCell label="Open findings" className={TD}>
                      <StatusPill tone={count > 0 ? 'warn' : 'go'}>{count} open</StatusPill>
                    </DataCell>
                    <DataCell label="Added" className={TD + ' whitespace-nowrap text-xs'}>
                      {formatTime(d.created_at)}
                    </DataCell>
                    {isAdmin ? (
                      <DataCell label="Actions" className={TD}>
                        <div className="flex flex-wrap gap-1.5">
                          <Button
                            busy={action.busy}
                            disabled={!checkGuard.allowed}
                            {...(checkGuard.title ? { title: checkGuard.title } : {})}
                            aria-label={
                              checkGuard.allowed
                                ? `Check ${d.name}`
                                : `Check ${d.name} (${NON_CHECKABLE_DOMAIN_REASON})`
                            }
                            onClick={() => checkDomain(d.name)}
                          >
                            <Play size={14} aria-hidden="true" />
                            Check
                          </Button>
                          <Button
                            variant="danger"
                            onClick={() => openRemoveDialog(d.name)}
                            aria-label={'Remove ' + d.name}
                          >
                            <Trash size={14} aria-hidden="true" />
                            Remove
                          </Button>
                        </div>
                      </DataCell>
                    ) : null}
                  </tr>
                );
              })}
            </tbody>
          </TableFrame>
        </section>
      ) : (
        <section className="parity-panel" aria-label="Discovered hosts">
          <TableFrame label="Discovered hosts">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Hostname
                </th>
                <th scope="col" className={TH}>
                  Parent
                </th>
                <th scope="col" className={TH}>
                  DNS resolution
                </th>
                <th scope="col" className={TH}>
                  State
                </th>
                {isAdmin ? (
                  <th scope="col" className={TH}>
                    Actions
                  </th>
                ) : null}
              </tr>
            </thead>
            <tbody className="ph-no-capture">
              <TableState
                columns={isAdmin ? 5 : 4}
                loading={hosts.loading && hosts.data === null}
                error={
                  hosts.error ? (
                    <ErrorNotice
                      code={hosts.error}
                      surface="page"
                      capability="hosts.discovered"
                      analytics={analytics}
                    />
                  ) : null
                }
                empty={!hosts.loading && hostItems.length === 0}
                emptyText="No hostnames discovered yet. Code and CT discovery record subdomains under watched domains here."
              />
              {hostItems.map((h) => {
                const watchGuard = domainActionGuard(h.name.text);
                return (
                  <tr key={h.name.text}>
                    <DataCell label="Hostname" className={TD + ' font-mono text-xs font-medium'}>
                      <Text value={h.name} />
                    </DataCell>
                    <DataCell label="Parent" className={TD + ' font-mono text-xs text-muted'}>
                      {h.parent}
                    </DataCell>
                    <DataCell label="Resolution" className={TD}>
                      {h.resolution ? (
                        <StatusPill tone={h.resolution === 'resolves' ? 'go' : 'neutral'}>
                          {label(h.resolution)}
                        </StatusPill>
                      ) : (
                        <span className="text-xs text-muted">Pending</span>
                      )}
                    </DataCell>
                    <DataCell label="State" className={TD}>
                      {h.watched ? (
                        <StatusPill tone="go" dot>
                          Watched
                        </StatusPill>
                      ) : h.dismissed_at ? (
                        <div className="flex flex-col gap-0.5">
                          <StatusPill>Dismissed</StatusPill>
                          {h.dismissed_reason ? (
                            <span className="text-xs text-muted">
                              <Text value={h.dismissed_reason} />
                            </span>
                          ) : null}
                        </div>
                      ) : (
                        <StatusPill tone="warn">Unwatched</StatusPill>
                      )}
                    </DataCell>
                    {isAdmin ? (
                      <DataCell label="Actions" className={TD}>
                        <div className="flex flex-wrap gap-1.5">
                          {!h.watched ? (
                            <Button
                              busy={action.busy}
                              disabled={!watchGuard.allowed}
                              {...(watchGuard.title ? { title: watchGuard.title } : {})}
                              aria-label={
                                watchGuard.allowed
                                  ? `Watch ${h.name.text}`
                                  : `Watch ${h.name.text} (${NON_CHECKABLE_DOMAIN_REASON})`
                              }
                              onClick={() => {
                                if (!watchGuard.allowed) return;
                                action.run(async () => {
                                  await api.call(
                                    'domains.add',
                                    { name: h.name.text },
                                    z.object({ name: z.string() })
                                  );
                                  domains.reload();
                                  hosts.reload();
                                  return `Watching ${h.name.text}.`;
                                });
                              }}
                            >
                              <Plus size={14} aria-hidden="true" />
                              Watch
                            </Button>
                          ) : null}
                          {!h.watched && !h.dismissed_at ? (
                            <Button onClick={() => openDismissDialog(h.name.text)}>
                              <XCircle size={14} aria-hidden="true" />
                              Dismiss
                            </Button>
                          ) : null}
                        </div>
                      </DataCell>
                    ) : null}
                  </tr>
                );
              })}
            </tbody>
          </TableFrame>
        </section>
      )}

      <Dialog
        open={removeTarget !== null}
        title="Remove watched domain"
        onClose={closeRemoveDialog}
      >
        <p className="text-sm text-muted">
          Stop checking <code className="ph-no-capture text-ink">{removeTarget}</code>? Existing
          findings stay on record while its asset is marked retired.
        </p>
        {removeAction.feedback}
        <div className="flex justify-end gap-2">
          <Button disabled={removeAction.busy} onClick={closeRemoveDialog}>
            Cancel
          </Button>
          <Button
            variant="danger"
            busy={removeAction.busy}
            busyLabel="Removing..."
            onClick={() => {
              if (removeTarget) removeDomain(removeTarget);
            }}
          >
            Remove domain
          </Button>
        </div>
      </Dialog>

      <Dialog
        open={dismissHost !== null}
        title="Dismiss discovered host"
        onClose={closeDismissDialog}
      >
        <form className="flex flex-col gap-3" onSubmit={submitDismiss}>
          <p className="text-sm text-muted">
            Record why <code className="ph-no-capture text-ink">{dismissHost}</code> does not need
            active monitoring.
          </p>
          <Field label="Reason" htmlFor={reasonId}>
            <input
              id={reasonId}
              className={INPUT + ' ph-no-capture'}
              required
              maxLength={500}
              placeholder="e.g. Example hostname in test fixture"
              value={dismissReason}
              aria-invalid={dismissError !== ''}
              onChange={(e) => {
                setDismissReason(e.target.value);
                if (dismissError) setDismissError('');
              }}
            />
          </Field>
          {dismissError ? (
            <p role="alert" className="text-sm text-danger">
              {dismissError}
            </p>
          ) : null}
          {dismissAction.feedback}
          <div className="flex justify-end gap-2">
            <Button disabled={dismissAction.busy} onClick={closeDismissDialog}>
              Cancel
            </Button>
            <Button
              type="submit"
              variant="primary"
              busy={dismissAction.busy}
              busyLabel="Dismissing..."
            >
              Dismiss host
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  );
}

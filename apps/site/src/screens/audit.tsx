// The audit log: every write and every refused or failed call, newest first, filtered by capability,
// actor and outcome.

import type { AuditFilterKey } from '@panoptes/analytics';
import type { AuditOutcome } from '@panoptes/core';
import { type ReactNode, useState } from 'react';
import { auditEntrySchema, pageOf } from '../api.js';
import { AUDIT_OUTCOMES, label } from '../enums.js';
import { formatTime, shortId } from '../format.js';
import { useLoad } from '../load.js';
import {
  Button,
  ErrorNotice,
  Field,
  INPUT,
  Pager,
  ScreenHeader,
  TD,
  TH,
  DataCell,
  TableFrame,
  TableState,
  Text,
  useApp,
} from '../ui.js';

const PAGE_SIZE = 25;

// Audited by the transport, not by a capability, so the capability list does not name them.
const AUTH_EVENTS = ['auth.signin', 'auth.signout', 'auth.failed', 'auth.rate_limited'];

interface Filters {
  capability: string;
  actor: 'anyone' | 'me';
  outcome: AuditOutcome | '';
}

export function AuditScreen(): ReactNode {
  const { api, analytics, account } = useApp();
  const [filters, setFilters] = useState<Filters>({ capability: '', actor: 'anyone', outcome: '' });
  const [cursors, setCursors] = useState<(string | null)[]>([null]);
  const cursor = cursors[cursors.length - 1] ?? null;
  const names = useLoad(() => api.capabilityNames(), 'capability-names');
  const input = {
    limit: PAGE_SIZE,
    ...(filters.capability === '' ? {} : { capability: filters.capability }),
    ...(filters.actor === 'me' ? { actor_id: account.id } : {}),
    ...(filters.outcome === '' ? {} : { outcome: filters.outcome }),
    ...(cursor === null ? {} : { cursor }),
  };
  const page = useLoad(
    () => api.call('audit.search', input, pageOf(auditEntrySchema)),
    JSON.stringify(input)
  );
  const items = page.data?.items ?? [];
  const nextCursor = page.data?.next_cursor ?? null;
  const capabilityOptions = [...(names.data ?? []), ...AUTH_EVENTS].sort();

  const apply = (next: Filters): void => {
    const keys: AuditFilterKey[] = [];
    if (next.capability !== '') keys.push('capability');
    if (next.outcome !== '') keys.push('outcome');
    if (next.actor === 'me') keys.push('actor_id');
    analytics.track('audit_filtered', { filter_keys: keys });
    setFilters(next);
    setCursors([null]);
  };

  return (
    <div className="flex flex-col gap-5">
      <ScreenHeader title="Audit log">
        <Button
          busy={names.loading || page.loading}
          busyLabel="Refreshing..."
          onClick={() => {
            names.reload();
            page.reload();
          }}
        >
          Refresh
        </Button>
      </ScreenHeader>
      {names.error ? (
        <p role="alert" className="text-sm text-danger">
          The list of operations is unavailable. Refresh to try again.
        </p>
      ) : null}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 lg:max-w-3xl">
        <Field label="Capability" htmlFor="audit-capability">
          <select
            id="audit-capability"
            className={INPUT}
            value={filters.capability}
            onChange={(event) => apply({ ...filters, capability: event.target.value })}
          >
            <option value="">Any capability</option>
            {capabilityOptions.map((name) => (
              <option key={name} value={name}>
                {name}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Actor" htmlFor="audit-actor">
          <select
            id="audit-actor"
            className={INPUT}
            value={filters.actor}
            onChange={(event) =>
              apply({ ...filters, actor: event.target.value === 'me' ? 'me' : 'anyone' })
            }
          >
            <option value="anyone">Anyone</option>
            <option value="me">Only me</option>
          </select>
        </Field>
        <Field label="Outcome" htmlFor="audit-outcome">
          <select
            id="audit-outcome"
            className={INPUT}
            value={filters.outcome}
            onChange={(event) =>
              apply({
                ...filters,
                outcome: AUDIT_OUTCOMES.find((value) => value === event.target.value) ?? '',
              })
            }
          >
            <option value="">Any outcome</option>
            {AUDIT_OUTCOMES.map((value) => (
              <option key={value} value={value}>
                {label(value)}
              </option>
            ))}
          </select>
        </Field>
      </div>
      <TableFrame layout="audit" label="Audit log">
        <thead role="rowgroup">
          <tr role="row">
            <th scope="col" className={TH}>
              Time
            </th>
            <th scope="col" className={TH}>
              Actor
            </th>
            <th scope="col" className={TH}>
              Capability
            </th>
            <th scope="col" className={TH}>
              Outcome
            </th>
            <th scope="col" className={TH}>
              Target
            </th>
            <th scope="col" className={TH}>
              Arguments
            </th>
          </tr>
        </thead>
        <tbody role="rowgroup">
          <TableState
            columns={6}
            loading={page.loading && page.data === null}
            error={
              page.error === null ? null : (
                <ErrorNotice
                  code={page.error}
                  surface="page"
                  capability="audit.search"
                  analytics={analytics}
                />
              )
            }
            empty={items.length === 0}
            emptyText="No audit entries match these filters."
          />
          {page.error === null
            ? items.map((entry) => (
                <tr role="row" key={entry.id}>
                  <DataCell label="Time" className={`${TD} whitespace-nowrap text-muted`}>
                    {formatTime(entry.at)}
                  </DataCell>
                  <DataCell label="Actor" className={`${TD} whitespace-nowrap`}>
                    {entry.actor_id === account.id
                      ? 'You'
                      : entry.actor_kind === 'system'
                        ? 'The platform'
                        : `${label(entry.actor_kind)} ${shortId(entry.actor_id ?? '')}`}
                  </DataCell>
                  <DataCell
                    label="Capability"
                    className={`${TD} font-mono text-xs whitespace-nowrap`}
                  >
                    {entry.capability}
                  </DataCell>
                  <DataCell label="Outcome" className={`${TD} whitespace-nowrap`}>
                    {label(entry.outcome)}
                    {entry.error_code === null ? null : (
                      <span className="text-muted"> ({label(entry.error_code)})</span>
                    )}
                  </DataCell>
                  <DataCell
                    label="Target"
                    className={`${TD} ph-no-capture max-w-48 font-mono text-xs [overflow-wrap:anywhere]`}
                  >
                    {!entry.target_id && !entry.target_kind ? 'None' : null}
                    {entry.target_kind === null ? null : `${entry.target_kind} `}
                    <Text value={entry.target_id} />
                  </DataCell>
                  <DataCell label="Arguments" className={`${TD} min-w-56 max-w-96`}>
                    <pre className="ph-no-capture max-h-20 overflow-auto font-mono text-xs whitespace-pre-wrap [overflow-wrap:anywhere]">
                      {entry.args.text}
                    </pre>
                  </DataCell>
                </tr>
              ))
            : null}
        </tbody>
      </TableFrame>
      <Pager
        canPrevious={cursors.length > 1}
        canNext={nextCursor !== null}
        busy={page.loading}
        onPrevious={() => setCursors((stack) => stack.slice(0, -1))}
        onNext={() => {
          if (nextCursor !== null) setCursors((stack) => [...stack, nextCursor]);
        }}
      />
    </div>
  );
}

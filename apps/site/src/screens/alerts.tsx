// Alerts: what the detections raised, most recent events first, with the detection, who or what
// the alert is about, the window of its events, its severity and state, and its case.

import type { AlertFilterKey } from '@panoptes/analytics';
import { ArrowUpRight } from '@phosphor-icons/react';
import { type ReactNode, useEffect } from 'react';
import { type Alert, alertSchema, pageOf } from '../api.js';
import { IdentityButton } from '../behaviour.js';
import { label } from '../enums.js';
import { formatWindow } from '../format.js';
import { identityOfActor } from '../identity.js';
import {
  IncidentFilters,
  IncidentState,
  QueueInfo,
  RefreshQueue,
  useIncidentFilters,
} from './incident-controls.js';
import { useLoad } from '../load.js';
import {
  DataCell,
  ErrorNotice,
  Link,
  Mark,
  Pager,
  ScreenHeader,
  TH,
  TableFrame,
  TableState,
  Text,
  useApp,
} from '../ui.js';

export function AlertAbout({
  alert,
}: {
  alert: Pick<Alert, 'actor_kind' | 'actor_id' | 'network' | 'subject_key'>;
}): ReactNode {
  const identity = identityOfActor(alert.actor_kind, alert.actor_id);
  const subjectKey = alert.subject_key ?? null;
  return (
    <>
      {identity ? <IdentityButton identity={identity} /> : null}
      {subjectKey ? (
        <bdi className="ph-no-capture block font-mono text-sm">
          <Text value={subjectKey} />
        </bdi>
      ) : null}
      {!identity && !alert.network && !subjectKey ? (
        <span className="text-muted">
          {alert.actor_kind ? label(alert.actor_kind) : 'No subject'}
        </span>
      ) : null}
      {alert.network ? <bdi className="block font-mono text-muted">{alert.network}</bdi> : null}
    </>
  );
}

export function AlertsScreen(): ReactNode {
  const { api, analytics } = useApp();
  const filters = useIncidentFilters('alerts');
  const {
    value: { state, severity, cursors, q },
    input,
    filtered,
  } = filters;
  const page = useLoad(
    () => api.call('alerts.search', input, pageOf(alertSchema)),
    JSON.stringify(input)
  );
  const items = page.loading ? [] : (page.data?.items ?? []);
  const nextCursor = page.data?.next_cursor ?? null;

  useEffect(() => {
    if (!filtered.current || page.loading || page.data === null) return;
    filtered.current = false;
    const keys: AlertFilterKey[] = [];
    if (state !== '') keys.push('state');
    if (severity !== '') keys.push('severity');
    analytics.track('alerts_filtered', {
      filter_keys: keys,
      state: state === '' ? null : state,
      severity: severity === '' ? null : severity,
      result_count: page.data.items.length,
    });
  }, [analytics, filtered, page.data, page.loading, state, severity]);

  return (
    <div className="incident-page">
      <ScreenHeader title="Alerts">
        <RefreshQueue busy={page.loading} reload={page.reload} />
      </ScreenHeader>
      <div className="incident-panel">
        <IncidentFilters filters={filters} reload={page.reload} />
        {!page.loading && !page.error && items.length > 0 ? (
          <QueueInfo count={items.length} page={cursors.length + 1} kind="alerts" />
        ) : null}
        <TableFrame layout="alerts" label="Alerts">
          <thead role="rowgroup">
            <tr role="row">
              <th scope="col" className={TH}>
                Rule &amp; summary
              </th>
              <th scope="col" className={TH}>
                Severity
              </th>
              <th scope="col" className={TH}>
                State
              </th>
              <th scope="col" className={TH}>
                About
              </th>
              <th scope="col" className={TH}>
                Event window
              </th>
              <th scope="col" className={TH}>
                Case
              </th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            <TableState
              columns={6}
              loading={page.loading}
              error={
                page.error === null ? null : (
                  <ErrorNotice
                    code={page.error}
                    surface="page"
                    capability="alerts.search"
                    analytics={analytics}
                  />
                )
              }
              empty={items.length === 0}
              emptyText={
                state === '' && severity === '' && !q && !cursors.length
                  ? 'No alerts yet. Review activity and rule settings in Detections.'
                  : 'No alert matches these filters.'
              }
            />
            {page.error === null
              ? items.map((alert) => {
                  return (
                    <tr key={alert.id} role="row" data-testid="alert-row">
                      <DataCell className="incident-main ph-no-capture">
                        <strong className="incident-rule">
                          <Text value={alert.detection_title} />
                        </strong>
                        {alert.summary ? (
                          <p className="incident-summary">
                            <Text value={alert.summary} />
                          </p>
                        ) : null}
                        <code className="incident-key">{alert.detection}</code>
                      </DataCell>
                      <DataCell label="Severity">
                        <Mark value={alert.severity} />
                      </DataCell>
                      <DataCell label="State">
                        <IncidentState value={alert.state} />
                      </DataCell>
                      <DataCell label="About" className="incident-about ph-no-capture">
                        <AlertAbout alert={alert} />
                      </DataCell>
                      <DataCell label="Event window" className="incident-date">
                        {alert.event_count} {alert.event_count === 1 ? 'event' : 'events'}
                        <small>{formatWindow(alert.first_event_at, alert.last_event_at)}</small>
                      </DataCell>
                      <DataCell className="incident-open">
                        {!alert.case_id ? (
                          <span className="text-muted">No case</span>
                        ) : (
                          <Link to={'/cases/' + alert.case_id} className="incident-case-link">
                            Open case <ArrowUpRight size={16} aria-hidden />
                          </Link>
                        )}
                      </DataCell>
                    </tr>
                  );
                })
              : null}
          </tbody>
        </TableFrame>
        <Pager
          canPrevious={cursors.length > 0}
          canNext={nextCursor !== null}
          busy={page.loading}
          onPrevious={filters.previous}
          onNext={() => {
            if (nextCursor !== null) filters.next(nextCursor);
          }}
        />
      </div>
    </div>
  );
}

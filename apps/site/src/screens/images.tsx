// Container images inventory (images.list): digest resolution, OS packages and open findings.
import { ArrowClockwise } from '@phosphor-icons/react';
import { type ReactNode, useId, useState } from 'react';
import { z } from 'zod';
import { pageOf } from '../api.js';
import { label } from '../enums.js';
import { formatTime, shortId } from '../format.js';
import { useLoad } from '../load.js';
import {
  Button,
  DataCell,
  ErrorNotice,
  Field,
  INPUT,
  Pager,
  ScreenHeader,
  TD,
  TH,
  TableFrame,
  TableState,
  Text,
  useApp,
} from '../ui.js';
import { outside } from './workflow-ui.js';
import { KpiStrip, StatusPill, type Tone, kpi } from './parity-ui.js';
import './parity.css';

const imageSchema = z.object({
  reference: outside,
  checked_at: z.string(),
  outcome: z.enum(['ok', 'not_run']),
  not_run_class: z.string().nullable(),
  digest: z.string().nullable(),
  digest_outcome: z.enum(['ok', 'not_run']).nullable(),
  digest_not_run_class: z.string().nullable(),
  read_at: z.string().nullable(),
  os_id: outside.nullable(),
  os_version: outside.nullable(),
  ecosystem: outside.nullable(),
  layers: z.int().nullable(),
  bytes: z.string().nullable(),
  packages_count: z.int(),
  open_findings: z.int(),
});

export interface ImageReadState {
  read: boolean;
  tone: Tone;
  badgeText: string;
  reason: string | null;
}

/**
 * A container image is "Read" only when both tag resolution (`outcome`) and digest/layer
 * inspection (`digest_outcome`) succeeded. Otherwise missing evidence must never look clean.
 */
export function imageReadState(img: {
  outcome: 'ok' | 'not_run';
  not_run_class: string | null;
  digest_outcome: 'ok' | 'not_run' | null;
  digest_not_run_class: string | null;
}): ImageReadState {
  if (img.outcome === 'ok' && img.digest_outcome === 'ok') {
    return { read: true, tone: 'go', badgeText: 'Read', reason: null };
  }
  const rawReason =
    img.outcome !== 'ok'
      ? (img.not_run_class ?? 'not_run')
      : (img.digest_not_run_class ?? 'not_run');
  const reason = rawReason === 'not_run' ? null : rawReason;
  return {
    read: false,
    tone: reason ? 'warn' : 'neutral',
    badgeText: 'Not run',
    reason,
  };
}

export function ImagesScreen(): ReactNode {
  const { api, analytics } = useApp();
  const searchId = useId();
  const outcomeId = useId();
  const [q, setQ] = useState('');
  const [appliedQ, setAppliedQ] = useState('');
  const [outcome, setOutcome] = useState('');
  const [cursors, setCursors] = useState<string[]>([]);

  const cursor = cursors.at(-1);
  const query = {
    ...(appliedQ ? { q: appliedQ } : {}),
    ...(outcome ? { outcome } : {}),
    ...(cursor ? { cursor } : {}),
    limit: 30,
  };
  const state = useLoad(
    () => api.call('images.list', query, pageOf(imageSchema)),
    JSON.stringify(query)
  );
  const items = state.data?.items ?? [];
  const readCount = items.filter((i) => imageReadState(i).read).length;
  const next = state.data?.next_cursor ?? null;

  return (
    <div className="parity-page">
      <ScreenHeader title="Images">
        <Button onClick={state.reload} busy={state.loading}>
          <ArrowClockwise size={16} aria-hidden="true" />
          Refresh
        </Button>
      </ScreenHeader>

      <KpiStrip
        label="Container images on this page"
        items={[
          { term: 'Images', ...kpi(state.data !== null, items.length) },
          {
            term: 'Read',
            ...kpi(state.data !== null, readCount, readCount > 0 ? 'go' : 'neutral'),
          },
          {
            term: 'Not read',
            ...kpi(
              state.data !== null,
              items.length - readCount,
              items.length > readCount ? 'warn' : 'neutral'
            ),
          },
          {
            term: 'Open findings',
            ...kpi(
              state.data !== null,
              items.reduce((sum, i) => sum + i.open_findings, 0)
            ),
          },
        ]}
      />

      <section className="parity-panel" aria-label="Container image filters">
        <form
          className="parity-filters"
          onSubmit={(e) => {
            e.preventDefault();
            setCursors([]);
            setAppliedQ(q.trim());
          }}
        >
          <div className="parity-field-wide">
            <Field label="Reference search" htmlFor={searchId}>
              <input
                id={searchId}
                className={INPUT + ' ph-no-capture'}
                placeholder="e.g. node:24-slim or postgres"
                value={q}
                onChange={(e) => setQ(e.target.value)}
              />
            </Field>
          </div>
          <div className="parity-field">
            <Field label="Outcome" htmlFor={outcomeId}>
              <select
                id={outcomeId}
                className={INPUT}
                value={outcome}
                onChange={(e) => {
                  setOutcome(e.target.value);
                  setCursors([]);
                }}
              >
                <option value="">All outcomes</option>
                <option value="ok">Resolved</option>
                <option value="not_run">Not run</option>
              </select>
            </Field>
          </div>
          <Button type="submit" variant="primary">
            Filter
          </Button>
          {appliedQ || outcome ? (
            <Button
              onClick={() => {
                setQ('');
                setAppliedQ('');
                setOutcome('');
                setCursors([]);
              }}
            >
              Clear
            </Button>
          ) : null}
        </form>

        <TableFrame label="Container images">
          <thead>
            <tr>
              <th scope="col" className={TH}>
                Reference
              </th>
              <th scope="col" className={TH}>
                Status
              </th>
              <th scope="col" className={TH}>
                OS &amp; packages
              </th>
              <th scope="col" className={TH}>
                Open findings
              </th>
              <th scope="col" className={TH}>
                Checked
              </th>
            </tr>
          </thead>
          <tbody className="ph-no-capture">
            <TableState
              columns={5}
              loading={state.loading && state.data === null}
              error={
                state.error ? (
                  <ErrorNotice
                    code={state.error}
                    surface="page"
                    capability="images.list"
                    analytics={analytics}
                  />
                ) : null
              }
              empty={!state.loading && items.length === 0}
              emptyText="No container images scanned yet. Enable the images scanner engine to inspect base images."
            />
            {items.map((img) => {
              const readState = imageReadState(img);
              return (
                <tr key={img.reference.text}>
                  <DataCell label="Reference" className={TD}>
                    <div className="font-mono text-xs font-medium text-ink">
                      <Text value={img.reference} />
                    </div>
                    {img.digest ? (
                      <div className="font-mono text-xs text-muted">{shortId(img.digest)}</div>
                    ) : null}
                  </DataCell>
                  <DataCell label="Status" className={TD}>
                    <div className="flex flex-col items-start gap-1">
                      <StatusPill tone={readState.tone} dot={readState.read}>
                        {readState.badgeText}
                      </StatusPill>
                      {readState.reason ? (
                        <span className="text-xs text-muted">{label(readState.reason)}</span>
                      ) : null}
                    </div>
                  </DataCell>
                  <DataCell label="OS and packages" className={TD + ' text-xs'}>
                    {readState.read ? (
                      <>
                        {img.os_id ? (
                          <span>
                            <Text value={img.os_id} />
                            {img.os_version ? (
                              <>
                                {' '}
                                <Text value={img.os_version} />
                              </>
                            ) : null}
                            {' / '}
                          </span>
                        ) : null}
                        <span>{img.packages_count.toLocaleString()} packages</span>
                        {img.layers !== null ? (
                          <span className="text-muted"> &middot; {img.layers} layers</span>
                        ) : null}
                      </>
                    ) : (
                      <span className="text-muted">Not read</span>
                    )}
                  </DataCell>
                  <DataCell label="Open findings" className={TD}>
                    {img.open_findings > 0 ? (
                      <StatusPill tone="stop">{img.open_findings}</StatusPill>
                    ) : readState.read ? (
                      <StatusPill tone="go">0</StatusPill>
                    ) : (
                      <StatusPill tone="neutral">Not read</StatusPill>
                    )}
                  </DataCell>
                  <DataCell label="Checked" className={TD + ' whitespace-nowrap text-xs'}>
                    {formatTime(img.checked_at)}
                  </DataCell>
                </tr>
              );
            })}
          </tbody>
        </TableFrame>

        <Pager
          canPrevious={cursors.length > 0}
          canNext={next !== null}
          busy={state.loading}
          onPrevious={() => setCursors((prev) => prev.slice(0, -1))}
          onNext={() => {
            if (next) setCursors((prev) => [...prev, next]);
          }}
        />
      </section>
    </div>
  );
}

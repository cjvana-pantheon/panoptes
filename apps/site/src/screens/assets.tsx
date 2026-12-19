// Assets inventory (assets.list): browsable catalog of repositories, packages, domains,
// edge functions, container images, runtimes and pull requests with kind and parent filtering.
import { ArrowClockwise } from '@phosphor-icons/react';
import { IDENTIFIER_PATTERN } from '@panoptes/core';
import { type ReactNode, useId, useState } from 'react';
import { z } from 'zod';
import { pageOf } from '../api.js';
import { ASSET_KINDS, label } from '../enums.js';
import { formatTime } from '../format.js';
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
import { KpiStrip, StatusPill } from './parity-ui.js';
import './parity.css';

const assetSchema = z.object({
  id: z.guid(),
  parent_id: z.guid().nullable(),
  key: z.string(),
  kind: z.string(),
  name: outside,
  first_seen_at: z.string(),
  last_seen_at: z.string(),
});

export function AssetsScreen(): ReactNode {
  const { api, analytics } = useApp();
  const kindId = useId();
  const parentId = useId();
  const [kind, setKind] = useState('');
  const [parentKey, setParentKey] = useState('');
  const [appliedParent, setAppliedParent] = useState('');
  const [parentError, setParentError] = useState('');
  const [cursors, setCursors] = useState<string[]>([]);

  const cursor = cursors.at(-1);
  const query = {
    ...(kind ? { kind } : {}),
    ...(appliedParent ? { parent_key: appliedParent } : {}),
    ...(cursor ? { cursor } : {}),
    limit: 50,
  };
  const state = useLoad(
    () => api.call('assets.list', query, pageOf(assetSchema)),
    JSON.stringify(query)
  );
  const items = state.data?.items ?? [];
  const next = state.data?.next_cursor ?? null;

  const byKind = new Map<string, number>();
  for (const item of items) byKind.set(item.kind, (byKind.get(item.kind) ?? 0) + 1);

  return (
    <div className="parity-page">
      <ScreenHeader title="Assets">
        <Button onClick={state.reload} busy={state.loading}>
          <ArrowClockwise size={16} aria-hidden="true" />
          Refresh
        </Button>
      </ScreenHeader>

      <KpiStrip
        label="Assets on this page"
        items={[
          { term: 'Shown', value: items.length },
          { term: 'Kinds', value: byKind.size },
          { term: 'Repositories', value: byKind.get('repo') ?? 0 },
          {
            term: 'Domains & sites',
            value: (byKind.get('domain') ?? 0) + (byKind.get('site') ?? 0),
          },
          { term: 'Edge functions', value: byKind.get('edge_function') ?? 0 },
        ]}
      />

      <section className="parity-panel" aria-label="Asset filters">
        <form
          className="parity-filters"
          onSubmit={(e) => {
            e.preventDefault();
            const trimmed = parentKey.trim();
            if (trimmed && !IDENTIFIER_PATTERN.test(trimmed)) {
              setParentError(
                'Parent asset key may only contain letters, digits, and . _ : / @ + # ~ = - with no spaces (max 300 characters).'
              );
              return;
            }
            setParentError('');
            setCursors([]);
            setAppliedParent(trimmed);
          }}
        >
          <div className="parity-field">
            <Field label="Kind" htmlFor={kindId}>
              <select
                id={kindId}
                className={INPUT}
                value={kind}
                onChange={(e) => {
                  setKind(e.target.value);
                  setCursors([]);
                }}
              >
                <option value="">All kinds</option>
                {ASSET_KINDS.map((k) => (
                  <option key={k} value={k}>
                    {label(k)}
                  </option>
                ))}
              </select>
            </Field>
          </div>
          <div className="parity-field-wide">
            <Field label="Parent asset key" htmlFor={parentId}>
              <input
                id={parentId}
                className={INPUT + ' ph-no-capture'}
                placeholder="e.g. repo:acme/app"
                maxLength={300}
                value={parentKey}
                aria-invalid={parentError ? true : undefined}
                onChange={(e) => {
                  setParentKey(e.target.value);
                  if (parentError) setParentError('');
                }}
              />
            </Field>
          </div>
          <Button type="submit" variant="primary">
            Filter
          </Button>
          {kind || appliedParent || parentError ? (
            <Button
              onClick={() => {
                setKind('');
                setParentKey('');
                setAppliedParent('');
                setParentError('');
                setCursors([]);
              }}
            >
              Clear
            </Button>
          ) : null}
        </form>
        {parentError ? (
          <p role="alert" className="parity-error">
            {parentError}
          </p>
        ) : null}

        <TableFrame label="Assets">
          <thead>
            <tr>
              <th scope="col" className={TH}>
                Name
              </th>
              <th scope="col" className={TH}>
                Kind
              </th>
              <th scope="col" className={TH}>
                Asset key
              </th>
              <th scope="col" className={TH}>
                First seen
              </th>
              <th scope="col" className={TH}>
                Last seen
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
                    capability="assets.list"
                    analytics={analytics}
                  />
                ) : null
              }
              empty={!state.loading && items.length === 0}
              emptyText="No assets match these filters. Add a repository, domain or CI report to populate assets."
            />
            {items.map((item) => (
              <tr key={item.id}>
                <DataCell label="Name" className={TD + ' font-medium'}>
                  <Text value={item.name} />
                </DataCell>
                <DataCell label="Kind" className={TD}>
                  <StatusPill>{label(item.kind)}</StatusPill>
                </DataCell>
                <DataCell label="Key" className={TD + ' font-mono text-xs text-muted'}>
                  {item.key}
                </DataCell>
                <DataCell label="First seen" className={TD + ' whitespace-nowrap text-xs'}>
                  {formatTime(item.first_seen_at)}
                </DataCell>
                <DataCell label="Last seen" className={TD + ' whitespace-nowrap text-xs'}>
                  {formatTime(item.last_seen_at)}
                </DataCell>
              </tr>
            ))}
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

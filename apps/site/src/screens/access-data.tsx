// Access & data posture (ciem.list, ciem.summary, dspm.list, dspm.classify).
// Inspect who-can-reach-what access graph entries (overly permissive roles, SECURITY DEFINER,
// RLS bypasses) and manage sensitive data classifications (PII, financial, credentials).
import { ArrowClockwise, Plus } from '@phosphor-icons/react';
import { type FormEvent, type ReactNode, useId, useState } from 'react';
import { z } from 'zod';
import { pageOf } from '../api.js';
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
  Pager,
  ScreenHeader,
  TD,
  TH,
  TableFrame,
  TableState,
  Text,
  useApp,
} from '../ui.js';
import { outside, useAction } from './workflow-ui.js';
import { isValidIdentifier } from './form-validation.js';
import { KpiStrip, StatusPill, kpi } from './parity-ui.js';
import './parity.css';

const PRINCIPAL_KINDS = [
  'role',
  'definer',
  'share_link',
  'bucket',
  'override',
  'function',
] as const;
const CIEM_RESOURCE_KINDS = [
  'table',
  'function',
  'bucket',
  'share_link',
  'edge_function',
  'policy',
  'override',
] as const;
const PRIVILEGES = ['read', 'write', 'execute', 'admin', 'public_access', 'bypass_rls'] as const;
const DSPM_RESOURCE_KINDS = ['table', 'column', 'bucket', 'edge_function', 'asset'] as const;
const DATA_CLASSES = ['public', 'internal', 'pii', 'financial', 'credentials'] as const;
const EXPOSURES = ['private', 'authenticated', 'public', 'unknown'] as const;
const ENCRYPTIONS = ['encrypted', 'hashed', 'plaintext', 'unknown'] as const;

const ciemEntrySchema = z.object({
  id: z.guid(),
  snapshot_id: z.guid(),
  repo: z.string().nullable(),
  branch: z.string().nullable(),
  principal: outside,
  principal_kind: z.string(),
  resource_kind: z.string(),
  resource_name: outside,
  privilege: z.string(),
  overly_permissive: z.boolean(),
  risk_reason: outside.nullable(),
  source_path: outside.nullable(),
  observed_at: z.string(),
});

const ciemSummarySchema = z.object({
  total_entries: z.int(),
  overly_permissive_count: z.int(),
  latest_snapshot_at: z.string().nullable(),
  by_principal_kind: z.array(
    z.object({ key: z.string(), total: z.int(), overly_permissive: z.int() })
  ),
  by_resource_kind: z.array(
    z.object({ key: z.string(), total: z.int(), overly_permissive: z.int() })
  ),
  by_privilege: z.array(z.object({ key: z.string(), total: z.int(), overly_permissive: z.int() })),
  top_risks: z.array(ciemEntrySchema),
});

const dspmItemSchema = z.object({
  id: z.guid(),
  resource_kind: z.enum(DSPM_RESOURCE_KINDS),
  resource_key: outside,
  data_class: z.enum(DATA_CLASSES),
  exposure: z.enum(EXPOSURES),
  encryption: z.enum(ENCRYPTIONS),
  source: z.enum(['scanner', 'manual']),
  manual_override: z.boolean(),
  source_path: outside.nullable(),
  reason: outside.nullable(),
  repo: z.string().nullable(),
  asset_key: z.string().nullable(),
  updated_at: z.string(),
});

const dspmListSchema = pageOf(dspmItemSchema).extend({
  counts: z.array(
    z.object({
      data_class: z.enum(DATA_CLASSES),
      total: z.int(),
      exposed_public: z.int(),
    })
  ),
});

function classTone(dataClass: string, exposure: string): 'stop' | 'warn' | 'go' | 'neutral' {
  if (
    exposure === 'public' &&
    (dataClass === 'pii' || dataClass === 'financial' || dataClass === 'credentials')
  )
    return 'stop';
  if (dataClass === 'credentials' || dataClass === 'financial' || dataClass === 'pii')
    return 'warn';
  if (dataClass === 'public') return 'neutral';
  return 'go';
}

export function AccessDataScreen(): ReactNode {
  const { api, account, analytics } = useApp();
  const isAdmin = account.role === 'admin';
  const [view, setView] = useState<'ciem' | 'dspm'>('ciem');

  // CIEM filters
  const [overlyOnly, setOverlyOnly] = useState(false);
  const [principalKind, setPrincipalKind] = useState('');
  const [ciemResourceKind, setCiemResourceKind] = useState('');
  const [privilege, setPrivilege] = useState('');
  const [ciemCursors, setCiemCursors] = useState<string[]>([]);

  // DSPM filters
  const [dataClass, setDataClass] = useState('');
  const [exposure, setExposure] = useState('');
  const [dspmCursors, setDspmCursors] = useState<string[]>([]);

  // Classify dialog
  const [classifyOpen, setClassifyOpen] = useState(false);
  const [cKind, setCKind] = useState<(typeof DSPM_RESOURCE_KINDS)[number]>('table');
  const [cKey, setCKey] = useState('');
  const [cClass, setCClass] = useState<(typeof DATA_CLASSES)[number]>('pii');
  const [cExposure, setCExposure] = useState<(typeof EXPOSURES)[number]>('private');
  const [cEncryption, setCEncryption] = useState<(typeof ENCRYPTIONS)[number]>('encrypted');
  const [cReason, setCReason] = useState('');
  const [classifyFormError, setClassifyFormError] = useState('');

  const pKindId = useId();
  const rKindId = useId();
  const privId = useId();
  const dClassId = useId();
  const expId = useId();
  const formKindId = useId();
  const formKeyId = useId();
  const formClassId = useId();
  const formExpId = useId();
  const formEncId = useId();
  const formReasonId = useId();

  const action = useAction();
  const classifyAction = useAction();

  const summary = useLoad(() => api.call('ciem.summary', {}, ciemSummarySchema), account.id);

  const ciemCursor = ciemCursors.at(-1);
  const ciemQuery = {
    ...(overlyOnly ? { overly_permissive: true } : {}),
    ...(principalKind ? { principal_kind: principalKind } : {}),
    ...(ciemResourceKind ? { resource_kind: ciemResourceKind } : {}),
    ...(privilege ? { privilege } : {}),
    ...(ciemCursor ? { cursor: ciemCursor } : {}),
    limit: 25,
  };
  const ciem = useLoad(
    () => api.call('ciem.list', ciemQuery, pageOf(ciemEntrySchema)),
    JSON.stringify(ciemQuery),
    { enabled: view === 'ciem' }
  );

  const dspmCursor = dspmCursors.at(-1);
  const dspmQuery = {
    ...(dataClass ? { data_class: dataClass } : {}),
    ...(exposure ? { exposure } : {}),
    ...(dspmCursor ? { cursor: dspmCursor } : {}),
    limit: 25,
  };
  const dspm = useLoad(
    () => api.call('dspm.list', dspmQuery, dspmListSchema),
    JSON.stringify(dspmQuery)
  );

  function openClassifyDialog(): void {
    classifyAction.reset();
    setClassifyFormError('');
    setClassifyOpen(true);
  }

  function closeClassifyDialog(): void {
    if (classifyAction.busy) return;
    classifyAction.reset();
    setClassifyFormError('');
    setClassifyOpen(false);
  }

  function saveClassification(event: FormEvent): void {
    event.preventDefault();
    const resource_key = cKey.trim();
    const reason = cReason.trim();
    if (!resource_key) {
      setClassifyFormError('Enter a resource key (for example public.billing_accounts).');
      return;
    }
    if (!isValidIdentifier(resource_key)) {
      setClassifyFormError(
        'Resource key may contain only letters, numbers, and . _ : / @ + # ~ = - without spaces.'
      );
      return;
    }
    if (!reason) {
      setClassifyFormError('Enter a classification rationale.');
      return;
    }
    setClassifyFormError('');
    classifyAction.run(async () => {
      await api.call(
        'dspm.classify',
        {
          resource_kind: cKind,
          resource_key,
          data_class: cClass,
          exposure: cExposure,
          encryption: cEncryption,
          reason,
          manual_override: true,
        },
        dspmItemSchema
      );
      setClassifyOpen(false);
      setClassifyFormError('');
      setCKey('');
      setCReason('');
      dspm.reload();
      action.announce(`Classified ${resource_key} as ${label(cClass)}.`);
    });
  }

  const overlyPermissive = summary.data?.overly_permissive_count ?? 0;
  const dspmCounts = dspm.data?.counts ?? [];
  const totalClassified = dspmCounts.reduce((sum, c) => sum + c.total, 0);
  const publicSensitive = dspmCounts
    .filter((c) => c.data_class !== 'public' && c.data_class !== 'internal')
    .reduce((sum, c) => sum + c.exposed_public, 0);

  return (
    <div className="parity-page">
      <ScreenHeader title="Access & data">
        <Button
          onClick={() => {
            summary.reload();
            ciem.reload();
            dspm.reload();
          }}
          busy={summary.loading || ciem.loading || dspm.loading}
        >
          <ArrowClockwise size={16} aria-hidden="true" />
          Refresh
        </Button>
        {isAdmin ? (
          <Button variant="primary" onClick={openClassifyDialog}>
            <Plus size={16} aria-hidden="true" />
            Classify data
          </Button>
        ) : null}
      </ScreenHeader>

      {action.feedback}

      <KpiStrip
        label="Access and data posture summary"
        items={[
          { term: 'CIEM entries', ...kpi(summary.data !== null, summary.data?.total_entries) },
          {
            term: 'Overly permissive',
            ...kpi(summary.data !== null, overlyPermissive, overlyPermissive > 0 ? 'stop' : 'go'),
          },
          { term: 'Classified resources', ...kpi(dspm.data !== null, totalClassified) },
          {
            term: 'Public sensitive',
            ...kpi(dspm.data !== null, publicSensitive, publicSensitive > 0 ? 'stop' : 'go'),
          },
        ]}
      />

      {summary.error ? (
        <ErrorNotice
          code={summary.error}
          surface="page"
          capability="ciem.summary"
          analytics={analytics}
          internalMessage="CIEM totals could not be loaded. Select Refresh to try again."
        />
      ) : null}

      <div className="parity-segments" role="group" aria-label="Access and data views">
        <button type="button" aria-pressed={view === 'ciem'} onClick={() => setView('ciem')}>
          Access graph (CIEM)
        </button>
        <button type="button" aria-pressed={view === 'dspm'} onClick={() => setView('dspm')}>
          Data sensitivity (DSPM)
        </button>
      </div>

      {view === 'ciem' ? (
        <section className="parity-panel" aria-label="CIEM access graph">
          <div className="parity-filters">
            <div className="parity-field">
              <Field label="Principal kind" htmlFor={pKindId}>
                <select
                  id={pKindId}
                  className={INPUT}
                  value={principalKind}
                  onChange={(e) => {
                    setPrincipalKind(e.target.value);
                    setCiemCursors([]);
                  }}
                >
                  <option value="">All principals</option>
                  {PRINCIPAL_KINDS.map((k) => (
                    <option key={k} value={k}>
                      {label(k)}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <div className="parity-field">
              <Field label="Resource kind" htmlFor={rKindId}>
                <select
                  id={rKindId}
                  className={INPUT}
                  value={ciemResourceKind}
                  onChange={(e) => {
                    setCiemResourceKind(e.target.value);
                    setCiemCursors([]);
                  }}
                >
                  <option value="">All resources</option>
                  {CIEM_RESOURCE_KINDS.map((k) => (
                    <option key={k} value={k}>
                      {label(k)}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <div className="parity-field">
              <Field label="Privilege" htmlFor={privId}>
                <select
                  id={privId}
                  className={INPUT}
                  value={privilege}
                  onChange={(e) => {
                    setPrivilege(e.target.value);
                    setCiemCursors([]);
                  }}
                >
                  <option value="">All privileges</option>
                  {PRIVILEGES.map((p) => (
                    <option key={p} value={p}>
                      {label(p)}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <label className="inline-flex min-h-9 cursor-pointer items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={overlyOnly}
                onChange={(e) => {
                  setOverlyOnly(e.target.checked);
                  setCiemCursors([]);
                }}
              />
              <span>Overly permissive only</span>
            </label>
          </div>

          <TableFrame label="CIEM access entries">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Principal
                </th>
                <th scope="col" className={TH}>
                  Privilege
                </th>
                <th scope="col" className={TH}>
                  Resource
                </th>
                <th scope="col" className={TH}>
                  Risk
                </th>
                <th scope="col" className={TH}>
                  Observed
                </th>
              </tr>
            </thead>
            <tbody className="ph-no-capture">
              <TableState
                columns={5}
                loading={ciem.loading && ciem.data === null}
                error={
                  ciem.error ? (
                    <ErrorNotice
                      code={ciem.error}
                      surface="page"
                      capability="ciem.list"
                      analytics={analytics}
                    />
                  ) : null
                }
                empty={!ciem.loading && (ciem.data?.items.length ?? 0) === 0}
                emptyText="No access graph entries recorded yet. Enable the CIEM scanner engine to audit SQL roles, SECURITY DEFINER functions and RLS policies."
              />
              {(ciem.data?.items ?? []).map((entry) => (
                <tr key={entry.id}>
                  <DataCell label="Principal" className={TD}>
                    <div className="font-mono text-xs font-medium text-ink">
                      <Text value={entry.principal} />
                    </div>
                    <div className="text-xs text-muted">{label(entry.principal_kind)}</div>
                  </DataCell>
                  <DataCell label="Privilege" className={TD}>
                    <StatusPill tone={entry.overly_permissive ? 'stop' : 'neutral'}>
                      {label(entry.privilege)}
                    </StatusPill>
                  </DataCell>
                  <DataCell label="Resource" className={TD}>
                    <div className="font-mono text-xs text-ink">
                      <Text value={entry.resource_name} />
                    </div>
                    <div className="font-mono text-xs text-muted">
                      {label(entry.resource_kind)}
                      {entry.repo ? <> &middot; {entry.repo}</> : null}
                    </div>
                  </DataCell>
                  <DataCell label="Risk" className={TD + ' text-xs'}>
                    {entry.overly_permissive ? (
                      <div>
                        <StatusPill tone="stop" dot>
                          Overly permissive
                        </StatusPill>
                        {entry.risk_reason ? (
                          <div className="mt-1 text-muted">
                            <Text value={entry.risk_reason} />
                          </div>
                        ) : null}
                      </div>
                    ) : (
                      <StatusPill tone="go">Scoped</StatusPill>
                    )}
                  </DataCell>
                  <DataCell label="Observed" className={TD + ' whitespace-nowrap text-xs'}>
                    {formatTime(entry.observed_at)}
                  </DataCell>
                </tr>
              ))}
            </tbody>
          </TableFrame>

          <Pager
            canPrevious={ciemCursors.length > 0}
            canNext={ciem.data?.next_cursor !== null && ciem.data?.next_cursor !== undefined}
            busy={ciem.loading}
            onPrevious={() => setCiemCursors((prev) => prev.slice(0, -1))}
            onNext={() => {
              const next = ciem.data?.next_cursor;
              if (next) setCiemCursors((prev) => [...prev, next]);
            }}
          />
        </section>
      ) : (
        <section className="parity-panel" aria-label="DSPM data classifications">
          <div className="parity-filters">
            <div className="parity-field">
              <Field label="Data class" htmlFor={dClassId}>
                <select
                  id={dClassId}
                  className={INPUT}
                  value={dataClass}
                  onChange={(e) => {
                    setDataClass(e.target.value);
                    setDspmCursors([]);
                  }}
                >
                  <option value="">All classes</option>
                  {DATA_CLASSES.map((c) => (
                    <option key={c} value={c}>
                      {label(c)}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <div className="parity-field">
              <Field label="Exposure" htmlFor={expId}>
                <select
                  id={expId}
                  className={INPUT}
                  value={exposure}
                  onChange={(e) => {
                    setExposure(e.target.value);
                    setDspmCursors([]);
                  }}
                >
                  <option value="">All exposures</option>
                  {EXPOSURES.map((ex) => (
                    <option key={ex} value={ex}>
                      {label(ex)}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
          </div>

          <TableFrame label="Data classifications">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Resource
                </th>
                <th scope="col" className={TH}>
                  Data class
                </th>
                <th scope="col" className={TH}>
                  Exposure
                </th>
                <th scope="col" className={TH}>
                  Encryption
                </th>
                <th scope="col" className={TH}>
                  Source
                </th>
              </tr>
            </thead>
            <tbody className="ph-no-capture">
              <TableState
                columns={5}
                loading={dspm.loading && dspm.data === null}
                error={
                  dspm.error ? (
                    <ErrorNotice
                      code={dspm.error}
                      surface="page"
                      capability="dspm.list"
                      analytics={analytics}
                    />
                  ) : null
                }
                empty={!dspm.loading && (dspm.data?.items.length ?? 0) === 0}
                emptyText="No data classifications match these filters. Run DSPM scanning or classify a table, column or bucket manually."
              />
              {(dspm.data?.items ?? []).map((item) => (
                <tr key={item.id}>
                  <DataCell label="Resource" className={TD}>
                    <div className="font-mono text-xs font-medium text-ink">
                      <Text value={item.resource_key} />
                    </div>
                    <div className="text-xs text-muted">
                      {label(item.resource_kind)}
                      {item.repo ? <> &middot; {item.repo}</> : null}
                    </div>
                    {item.reason ? (
                      <div className="text-xs text-muted">
                        <Text value={item.reason} />
                      </div>
                    ) : null}
                  </DataCell>
                  <DataCell label="Data class" className={TD}>
                    <StatusPill tone={classTone(item.data_class, item.exposure)} dot>
                      {label(item.data_class)}
                    </StatusPill>
                  </DataCell>
                  <DataCell label="Exposure" className={TD}>
                    <StatusPill tone={item.exposure === 'public' ? 'stop' : 'neutral'}>
                      {label(item.exposure)}
                    </StatusPill>
                  </DataCell>
                  <DataCell label="Encryption" className={TD + ' text-xs'}>
                    {label(item.encryption)}
                  </DataCell>
                  <DataCell label="Source" className={TD + ' text-xs text-muted'}>
                    {item.manual_override ? 'Manual override' : label(item.source)}
                  </DataCell>
                </tr>
              ))}
            </tbody>
          </TableFrame>

          <Pager
            canPrevious={dspmCursors.length > 0}
            canNext={dspm.data?.next_cursor !== null && dspm.data?.next_cursor !== undefined}
            busy={dspm.loading}
            onPrevious={() => setDspmCursors((prev) => prev.slice(0, -1))}
            onNext={() => {
              const next = dspm.data?.next_cursor;
              if (next) setDspmCursors((prev) => [...prev, next]);
            }}
          />
        </section>
      )}

      <Dialog
        open={classifyOpen}
        title="Classify sensitive data resource"
        onClose={closeClassifyDialog}
      >
        <form className="flex flex-col gap-3" onSubmit={saveClassification}>
          <Field label="Resource kind" htmlFor={formKindId}>
            <select
              id={formKindId}
              className={INPUT}
              value={cKind}
              onChange={(e) => setCKind(e.target.value as (typeof DSPM_RESOURCE_KINDS)[number])}
            >
              {DSPM_RESOURCE_KINDS.map((k) => (
                <option key={k} value={k}>
                  {label(k)}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Resource key" htmlFor={formKeyId} hint="e.g. public.billing_accounts">
            <input
              id={formKeyId}
              className={INPUT + ' ph-no-capture'}
              required
              value={cKey}
              onChange={(e) => setCKey(e.target.value)}
            />
          </Field>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <Field label="Data class" htmlFor={formClassId}>
              <select
                id={formClassId}
                className={INPUT}
                value={cClass}
                onChange={(e) => setCClass(e.target.value as (typeof DATA_CLASSES)[number])}
              >
                {DATA_CLASSES.map((c) => (
                  <option key={c} value={c}>
                    {label(c)}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Exposure" htmlFor={formExpId}>
              <select
                id={formExpId}
                className={INPUT}
                value={cExposure}
                onChange={(e) => setCExposure(e.target.value as (typeof EXPOSURES)[number])}
              >
                {EXPOSURES.map((ex) => (
                  <option key={ex} value={ex}>
                    {label(ex)}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Encryption" htmlFor={formEncId}>
              <select
                id={formEncId}
                className={INPUT}
                value={cEncryption}
                onChange={(e) => setCEncryption(e.target.value as (typeof ENCRYPTIONS)[number])}
              >
                {ENCRYPTIONS.map((en) => (
                  <option key={en} value={en}>
                    {label(en)}
                  </option>
                ))}
              </select>
            </Field>
          </div>
          <Field label="Classification rationale" htmlFor={formReasonId}>
            <input
              id={formReasonId}
              className={INPUT + ' ph-no-capture'}
              required
              placeholder="Why this sensitivity class applies"
              value={cReason}
              onChange={(e) => setCReason(e.target.value)}
            />
          </Field>
          {classifyFormError ? (
            <p role="alert" className="text-xs text-danger">
              {classifyFormError}
            </p>
          ) : null}
          {classifyAction.feedback}
          <div className="flex justify-end gap-2 pt-2">
            <Button disabled={classifyAction.busy} onClick={closeClassifyDialog}>
              Cancel
            </Button>
            <Button
              type="submit"
              variant="primary"
              busy={classifyAction.busy}
              busyLabel="Saving..."
            >
              Save classification
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  );
}

// Advisories, supply chain and CycloneDX SBOM export (intel.search/get, supply.list, sbom.export).
import { ArrowClockwise, ArrowSquareOut, DownloadSimple } from '@phosphor-icons/react';
import { type FormEvent, type ReactNode, useId, useState } from 'react';
import { z } from 'zod';
import { pageOf } from '../api.js';
import { SEVERITIES, label } from '../enums.js';
import { formatTime, jsonStrings, shortCommit } from '../format.js';
import { useLoad } from '../load.js';
import {
  Button,
  DataCell,
  ErrorNotice,
  Field,
  INPUT,
  Link,
  Mark,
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
import { isRepoName, isValidBranchName } from './form-validation.js';
import {
  KpiStrip,
  StatusPill,
  type Tone,
  downloadTextFile,
  kpi,
  loadAllRepos,
  onSelectableRowKeyDown,
} from './parity-ui.js';
import './parity.css';

const advisorySummarySchema = z.object({
  id: z.guid(),
  key: z.string(),
  identifiers: outside,
  title: outside,
  summary: outside.nullable(),
  exploited: z.boolean(),
  exploit_available: z.boolean(),
  severity: z.enum(SEVERITIES).nullable(),
  kev: z.boolean(),
  epss: z.number().nullable(),
  matches: z.object({
    open: z.int(),
    awaiting_promotion: z.int(),
    suppressed: z.int(),
    gone: z.int(),
  }),
});

const advisoryDetailSchema = z.object({
  key: z.string(),
  identifiers: outside,
  title: outside,
  summary: outside.nullable(),
  exploited: z.boolean(),
  exploit_available: z.boolean(),
  severity: z.enum(SEVERITIES).nullable(),
  signals: z.array(
    z.object({
      cve: z.string(),
      kev: z.boolean(),
      epss: z.number().nullable(),
      exploit_sources: z.array(z.string()),
    })
  ),
  matches: z.array(
    z.object({
      id: z.guid(),
      repo: z.string(),
      ecosystem: z.string(),
      package: outside,
      state: z.string(),
      finding_id: z.guid().nullable(),
      finding_severity: z.enum(SEVERITIES).nullable(),
      scope: z.string().nullable(),
      fixed_version: outside.nullable(),
    })
  ),
});

const supplyItemSchema = z.object({
  ecosystem: z.string(),
  package: outside,
  version: outside,
  checked_at: z.string(),
  outcome: z.enum(['ok', 'not_run']),
  not_run_class: z.string().nullable(),
  deprecated: outside.nullable(),
  yanked: z.boolean(),
  yank_reason: outside.nullable(),
  removed: z.string().nullable(),
  licence: outside.nullable(),
  publisher: outside.nullable(),
  install_script: z.boolean().nullable(),
  latest: outside.nullable(),
  risk_read: z.boolean(),
});

// Why the scanner could not read a package version from its registry, in words.
const SUPPLY_NOT_RUN: Record<string, string> = {
  unreachable: 'Registry unreachable',
  http_error: 'Registry returned an error',
  too_large: 'Registry answer too large',
  malformed: 'Registry answer not readable',
  // Removed from the registry, or private and never in the public one.
  not_found: 'Not found in the registry',
  rate_limited: 'Rate limited',
};

/**
 * The badges for one registry row. A failed read keeps whatever facts an earlier read stored, so
 * it shows as Not run beside them. Only a completed read with no flags is Clean.
 */
export function supplyFlags(
  item: Pick<
    z.output<typeof supplyItemSchema>,
    'outcome' | 'not_run_class' | 'yanked' | 'removed' | 'deprecated' | 'install_script'
  >
): { flags: { text: string; tone: Tone }[]; reason: string | null } {
  const unread = item.outcome !== 'ok';
  const cls = unread ? item.not_run_class : null;
  const flags: { text: string; tone: Tone }[] = [];
  if (unread) flags.push({ text: 'Not run', tone: cls ? 'warn' : 'neutral' });
  if (item.yanked) flags.push({ text: 'Yanked', tone: 'stop' });
  if (item.removed) flags.push({ text: label(item.removed), tone: 'stop' });
  if (item.deprecated) flags.push({ text: 'Deprecated', tone: 'warn' });
  if (item.install_script) flags.push({ text: 'Install script', tone: 'warn' });
  if (flags.length === 0) flags.push({ text: 'Clean', tone: 'go' });
  return { flags, reason: cls ? (SUPPLY_NOT_RUN[cls] ?? label(cls)) : null };
}

const sbomResultSchema = z.object({
  repo: z.string(),
  branch: z.string(),
  commit: z.string().nullable(),
  spec_version: z.string(),
  components: z.int(),
  document: outside,
});

const repoBriefSchema = z.object({ name: z.string(), branches: z.array(z.string()) });

export function AdvisoriesScreen(): ReactNode {
  const { api, account, analytics } = useApp();
  const [view, setView] = useState<'advisories' | 'supply' | 'sbom'>('advisories');

  // Intel filters
  const [q, setQ] = useState('');
  const [appliedQ, setAppliedQ] = useState('');
  const [severity, setSeverity] = useState('');
  const [kevOnly, setKevOnly] = useState(false);
  const [matchedOnly, setMatchedOnly] = useState(true);
  const [intelCursors, setIntelCursors] = useState<string[]>([]);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);

  // Supply filters
  const [supplyEco, setSupplyEco] = useState('');
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  const [supplyCursors, setSupplyCursors] = useState<string[]>([]);

  // SBOM export state
  const [sbomRepo, setSbomRepo] = useState('');
  const [sbomBranch, setSbomBranch] = useState('main');
  const [lastSbom, setLastSbom] = useState<{
    repo: string;
    branch: string;
    commit: string | null;
    components: number;
  } | null>(null);

  const qId = useId();
  const sevId = useId();
  const ecoId = useId();
  const sbomRepoId = useId();
  const sbomBranchId = useId();
  const sbomAction = useAction();

  const intelCursor = intelCursors.at(-1);
  const intelQuery = {
    ...(appliedQ ? { q: appliedQ } : {}),
    ...(severity ? { severity } : {}),
    ...(kevOnly ? { exploited: true } : {}),
    matched_only: matchedOnly,
    ...(intelCursor ? { cursor: intelCursor } : {}),
    limit: 25,
  };
  const intel = useLoad(
    () => api.call('intel.search', intelQuery, pageOf(advisorySummarySchema)),
    JSON.stringify(intelQuery),
    { enabled: view === 'advisories' }
  );
  const intelItems = intel.data?.items ?? [];
  const activeKey = selectedKey ?? intelItems[0]?.key ?? null;

  const intelDetail = useLoad(
    () =>
      activeKey
        ? api.call('intel.get', { key: activeKey }, advisoryDetailSchema)
        : Promise.resolve(null),
    activeKey ?? '',
    { enabled: view === 'advisories' && activeKey !== null }
  );

  const supplyCursor = supplyCursors.at(-1);
  const supplyQuery = {
    ...(supplyEco ? { ecosystem: supplyEco } : {}),
    ...(flaggedOnly ? { flagged_only: true } : {}),
    ...(supplyCursor ? { cursor: supplyCursor } : {}),
    limit: 30,
  };
  const supply = useLoad(
    () => api.call('supply.list', supplyQuery, pageOf(supplyItemSchema)),
    JSON.stringify(supplyQuery),
    { enabled: view === 'supply' }
  );

  const repos = useLoad(() => loadAllRepos(api, repoBriefSchema), account.id, {
    enabled: view === 'sbom',
  });

  const [sbomError, setSbomError] = useState('');

  function exportSbom(event: FormEvent): void {
    event.preventDefault();
    const repo = sbomRepo.trim();
    const branch = sbomBranch.trim();
    if (!repo || !isRepoName(repo)) {
      setSbomError('Enter a valid repository name such as demo/shop.');
      return;
    }
    if (!branch || !isValidBranchName(branch)) {
      setSbomError('Enter a valid branch name such as main.');
      return;
    }
    setSbomError('');
    sbomAction.run(async () => {
      const res = await api.call('sbom.export', { repo, branch }, sbomResultSchema);
      const safeName = repo.replace(/[^a-zA-Z0-9._-]+/g, '-');
      downloadTextFile(`sbom-${safeName}-${branch}.cdx.json`, res.document.text + '\n');
      setLastSbom({
        repo: res.repo,
        branch: res.branch,
        commit: res.commit,
        components: res.components,
      });
      return `Downloaded CycloneDX ${res.spec_version} SBOM (${res.components} components).`;
    });
  }

  return (
    <div className="parity-page">
      <ScreenHeader title="Advisories & supply">
        <Button
          onClick={() => {
            if (view === 'advisories') {
              intel.reload();
              intelDetail.reload();
            } else if (view === 'supply') {
              supply.reload();
            } else {
              repos.reload();
            }
          }}
          busy={intel.loading || supply.loading}
        >
          <ArrowClockwise size={16} aria-hidden="true" />
          Refresh
        </Button>
      </ScreenHeader>

      <div className="parity-segments" role="group" aria-label="Advisories and supply views">
        <button
          type="button"
          aria-pressed={view === 'advisories'}
          onClick={() => setView('advisories')}
        >
          Advisories (CVE / KEV)
        </button>
        <button type="button" aria-pressed={view === 'supply'} onClick={() => setView('supply')}>
          Supply chain registry
        </button>
        <button type="button" aria-pressed={view === 'sbom'} onClick={() => setView('sbom')}>
          SBOM export
        </button>
      </div>

      {view === 'advisories' ? (
        <>
          <KpiStrip
            label="Advisory summary"
            items={[
              { term: 'Advisories shown', ...kpi(intel.data !== null, intelItems.length) },
              {
                term: 'CISA KEV',
                ...kpi(
                  intel.data !== null,
                  intelItems.filter((a) => a.kev || a.exploited).length,
                  intelItems.some((a) => a.kev || a.exploited) ? 'stop' : 'neutral'
                ),
              },
              {
                term: 'Open matches',
                ...kpi(
                  intel.data !== null,
                  intelItems.reduce((sum, a) => sum + a.matches.open, 0)
                ),
              },
              {
                term: 'Exploit available',
                ...kpi(intel.data !== null, intelItems.filter((a) => a.exploit_available).length),
              },
            ]}
          />
          <div className="parity-split">
            <section className="parity-panel" aria-label="Advisories list">
              <form
                className="parity-filters"
                onSubmit={(e) => {
                  e.preventDefault();
                  setIntelCursors([]);
                  setAppliedQ(q.trim());
                }}
              >
                <div className="parity-field-wide">
                  <Field label="Search CVE, GHSA or title" htmlFor={qId}>
                    <input
                      id={qId}
                      className={INPUT + ' ph-no-capture'}
                      placeholder="e.g. CVE-2026 or GHSA"
                      value={q}
                      onChange={(e) => setQ(e.target.value)}
                    />
                  </Field>
                </div>
                <div className="parity-field">
                  <Field label="Severity" htmlFor={sevId}>
                    <select
                      id={sevId}
                      className={INPUT}
                      value={severity}
                      onChange={(e) => {
                        setSeverity(e.target.value);
                        setIntelCursors([]);
                      }}
                    >
                      <option value="">All severities</option>
                      {SEVERITIES.map((s) => (
                        <option key={s} value={s}>
                          {label(s)}
                        </option>
                      ))}
                    </select>
                  </Field>
                </div>
                <label className="inline-flex min-h-9 cursor-pointer items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={kevOnly}
                    onChange={(e) => {
                      setKevOnly(e.target.checked);
                      setIntelCursors([]);
                    }}
                  />
                  <span>KEV only</span>
                </label>
                <label className="inline-flex min-h-9 cursor-pointer items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={matchedOnly}
                    onChange={(e) => {
                      setMatchedOnly(e.target.checked);
                      setIntelCursors([]);
                    }}
                  />
                  <span>Matched only</span>
                </label>
                <Button type="submit" variant="primary">
                  Search
                </Button>
              </form>

              <TableFrame label="Advisories">
                <thead>
                  <tr>
                    <th scope="col" className={TH}>
                      Advisory
                    </th>
                    <th scope="col" className={TH}>
                      Severity
                    </th>
                    <th scope="col" className={TH}>
                      Signals
                    </th>
                    <th scope="col" className={TH}>
                      Matches
                    </th>
                  </tr>
                </thead>
                <tbody className="ph-no-capture">
                  <TableState
                    columns={4}
                    loading={intel.loading && intel.data === null}
                    error={
                      intel.error ? (
                        <ErrorNotice
                          code={intel.error}
                          surface="page"
                          capability="intel.search"
                          analytics={analytics}
                        />
                      ) : null
                    }
                    empty={!intel.loading && intelItems.length === 0}
                    emptyText="No advisories match these filters."
                  />
                  {intelItems.map((adv) => (
                    <tr
                      key={adv.id}
                      className="parity-row-clickable"
                      tabIndex={0}
                      aria-selected={activeKey === adv.key}
                      onClick={() => setSelectedKey(adv.key)}
                      onKeyDown={(e) => onSelectableRowKeyDown(e, () => setSelectedKey(adv.key))}
                    >
                      <DataCell label="Advisory" className={TD}>
                        <div className="font-mono text-xs font-medium text-ink">{adv.key}</div>
                        <div className="text-xs text-muted">
                          <Text value={adv.title} />
                        </div>
                      </DataCell>
                      <DataCell label="Severity" className={TD}>
                        {adv.severity ? <Mark value={adv.severity} /> : '-'}
                      </DataCell>
                      <DataCell label="Signals" className={TD}>
                        <div className="flex flex-wrap gap-1">
                          {adv.kev || adv.exploited ? (
                            <StatusPill tone="stop">KEV</StatusPill>
                          ) : null}
                          {adv.exploit_available ? (
                            <StatusPill tone="warn">Exploit</StatusPill>
                          ) : null}
                          {adv.epss !== null ? (
                            <span className="font-mono text-xs text-muted">
                              EPSS {(adv.epss * 100).toFixed(1)}%
                            </span>
                          ) : null}
                        </div>
                      </DataCell>
                      <DataCell label="Matches" className={TD + ' font-mono text-xs'}>
                        {adv.matches.open} open
                      </DataCell>
                    </tr>
                  ))}
                </tbody>
              </TableFrame>

              <Pager
                canPrevious={intelCursors.length > 0}
                canNext={intel.data?.next_cursor !== null && intel.data?.next_cursor !== undefined}
                busy={intel.loading}
                onPrevious={() => setIntelCursors((prev) => prev.slice(0, -1))}
                onNext={() => {
                  const next = intel.data?.next_cursor;
                  if (next) setIntelCursors((prev) => [...prev, next]);
                }}
              />
            </section>

            <aside className="parity-panel" aria-label="Advisory details">
              <h2>Advisory details</h2>
              {!activeKey ? (
                <p className="text-sm text-muted">
                  Select an advisory to inspect CVE signals and package matches.
                </p>
              ) : intelDetail.loading && !intelDetail.data ? (
                <p className="text-sm text-muted" role="status">
                  Loading advisory...
                </p>
              ) : intelDetail.error ? (
                <ErrorNotice
                  code={intelDetail.error}
                  surface="page"
                  capability="intel.get"
                  analytics={analytics}
                />
              ) : intelDetail.data ? (
                <div className="flex flex-col gap-4 ph-no-capture text-sm">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs">{intelDetail.data.key}</span>
                      {intelDetail.data.severity ? (
                        <Mark value={intelDetail.data.severity} />
                      ) : null}
                    </div>
                    <h3 className="mt-1 text-base font-medium text-ink">
                      <Text value={intelDetail.data.title} />
                    </h3>
                    <p className="mt-1 font-mono text-xs text-muted">
                      {jsonStrings(intelDetail.data.identifiers.text).join(', ')}
                    </p>
                  </div>
                  {intelDetail.data.summary ? (
                    <p className="text-xs text-muted">
                      <Text value={intelDetail.data.summary} />
                    </p>
                  ) : null}
                  {intelDetail.data.signals.length > 0 ? (
                    <div>
                      <p className="tag-type mb-1.5 text-muted">Exploit signals</p>
                      <ul className="flex flex-col gap-1 text-xs">
                        {intelDetail.data.signals.map((s) => (
                          <li key={s.cve} className="flex flex-wrap items-center gap-2 font-mono">
                            <span>{s.cve}</span>
                            {s.kev ? <StatusPill tone="stop">CISA KEV</StatusPill> : null}
                            {s.epss !== null ? (
                              <span className="text-muted">EPSS {(s.epss * 100).toFixed(1)}%</span>
                            ) : null}
                            {s.exploit_sources.length > 0 ? (
                              <StatusPill tone="warn">{s.exploit_sources.join(', ')}</StatusPill>
                            ) : null}
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}
                  <div>
                    <p className="tag-type mb-1.5 text-muted">
                      Repository matches ({intelDetail.data.matches.length})
                    </p>
                    <ul className="divide-y divide-line rounded-[var(--radius-control)] border border-line text-xs">
                      {intelDetail.data.matches.map((m) => (
                        <li key={m.id} className="flex flex-col gap-1 px-3 py-2">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-mono font-medium text-ink">
                              {m.repo} &middot; <Text value={m.package} /> ({m.ecosystem})
                            </span>
                            <StatusPill tone={m.state === 'open' ? 'stop' : 'neutral'}>
                              {label(m.state)}
                            </StatusPill>
                          </div>
                          <div className="flex flex-wrap items-center gap-2 text-muted">
                            {m.scope ? <span>Scope: {m.scope}</span> : null}
                            {m.fixed_version ? (
                              <span>
                                Fix: <Text value={m.fixed_version} />
                              </span>
                            ) : null}
                            {m.finding_id ? (
                              <Link
                                to={'/findings/' + m.finding_id}
                                className="inline-flex items-center gap-1 text-accent hover:underline"
                              >
                                Open finding
                                <ArrowSquareOut size={12} aria-hidden="true" />
                              </Link>
                            ) : null}
                          </div>
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>
              ) : null}
            </aside>
          </div>
        </>
      ) : null}

      {view === 'supply' ? (
        <section className="parity-panel" aria-label="Supply chain registry facts">
          <div className="parity-filters">
            <div className="parity-field">
              <Field label="Ecosystem" htmlFor={ecoId}>
                <select
                  id={ecoId}
                  className={INPUT}
                  value={supplyEco}
                  onChange={(e) => {
                    setSupplyEco(e.target.value);
                    setSupplyCursors([]);
                  }}
                >
                  <option value="">All ecosystems</option>
                  <option value="npm">npm</option>
                  <option value="cargo">cargo</option>
                  <option value="pypi">pypi</option>
                </select>
              </Field>
            </div>
            <label className="inline-flex min-h-9 cursor-pointer items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={flaggedOnly}
                onChange={(e) => {
                  setFlaggedOnly(e.target.checked);
                  setSupplyCursors([]);
                }}
              />
              <span>Flagged only (yanked, deprecated, removed)</span>
            </label>
          </div>

          <TableFrame label="Supply chain packages">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Package
                </th>
                <th scope="col" className={TH}>
                  Version
                </th>
                <th scope="col" className={TH}>
                  Risk flags
                </th>
                <th scope="col" className={TH}>
                  Licence
                </th>
                <th scope="col" className={TH}>
                  Checked
                </th>
              </tr>
            </thead>
            <tbody className="ph-no-capture">
              <TableState
                columns={5}
                loading={supply.loading && supply.data === null}
                error={
                  supply.error ? (
                    <ErrorNotice
                      code={supply.error}
                      surface="page"
                      capability="supply.list"
                      analytics={analytics}
                    />
                  ) : null
                }
                empty={!supply.loading && (supply.data?.items.length ?? 0) === 0}
                emptyText="No cached supply chain package facts match these filters."
              />
              {(supply.data?.items ?? []).map((item) => {
                const { flags, reason } = supplyFlags(item);
                return (
                  <tr key={`${item.ecosystem}:${item.package.text}:${item.version.text}`}>
                    <DataCell label="Package" className={TD}>
                      <div className="font-mono text-xs font-medium text-ink">
                        <Text value={item.package} />
                      </div>
                      <div className="font-mono text-xs text-muted">{item.ecosystem}</div>
                    </DataCell>
                    <DataCell label="Version" className={TD + ' font-mono text-xs'}>
                      <Text value={item.version} />
                      {item.latest ? (
                        <div className="text-muted">
                          latest <Text value={item.latest} />
                        </div>
                      ) : null}
                    </DataCell>
                    <DataCell label="Flags" className={TD}>
                      <div className="flex flex-col items-start gap-1">
                        <div className="flex flex-wrap gap-1">
                          {flags.map((flag) => (
                            <StatusPill key={flag.text} tone={flag.tone}>
                              {flag.text}
                            </StatusPill>
                          ))}
                        </div>
                        {reason ? <span className="text-xs text-muted">{reason}</span> : null}
                      </div>
                    </DataCell>
                    <DataCell label="Licence" className={TD + ' font-mono text-xs text-muted'}>
                      {item.licence ? <Text value={item.licence} /> : '-'}
                    </DataCell>
                    <DataCell label="Checked" className={TD + ' whitespace-nowrap text-xs'}>
                      {item.outcome === 'ok' ? null : 'Tried '}
                      {formatTime(item.checked_at)}
                    </DataCell>
                  </tr>
                );
              })}
            </tbody>
          </TableFrame>

          <Pager
            canPrevious={supplyCursors.length > 0}
            canNext={supply.data?.next_cursor !== null && supply.data?.next_cursor !== undefined}
            busy={supply.loading}
            onPrevious={() => setSupplyCursors((prev) => prev.slice(0, -1))}
            onNext={() => {
              const next = supply.data?.next_cursor;
              if (next) setSupplyCursors((prev) => [...prev, next]);
            }}
          />
        </section>
      ) : null}

      {view === 'sbom' ? (
        <section className="parity-panel" aria-label="CycloneDX SBOM export">
          <h2>Export CycloneDX 1.7 SBOM</h2>
          <p className="text-sm text-muted">
            Generates a CycloneDX 1.7 JSON software bill of materials from the last synced inventory
            of a watched repository branch.
          </p>
          <form className="parity-filters" onSubmit={exportSbom}>
            <div className="parity-field-wide">
              <Field label="Repository" htmlFor={sbomRepoId}>
                <input
                  id={sbomRepoId}
                  className={INPUT + ' ph-no-capture'}
                  list="sbom-repo-options"
                  required
                  placeholder="e.g. acme/app"
                  value={sbomRepo}
                  onChange={(e) => {
                    setSbomRepo(e.target.value);
                    const found = repos.data?.find((r) => r.name === e.target.value);
                    if (found?.branches[0]) setSbomBranch(found.branches[0]);
                  }}
                />
                <datalist id="sbom-repo-options">
                  {(repos.data ?? []).map((r) => (
                    <option key={r.name} value={r.name} />
                  ))}
                </datalist>
              </Field>
            </div>
            <div className="parity-field">
              <Field label="Branch" htmlFor={sbomBranchId}>
                <input
                  id={sbomBranchId}
                  className={INPUT + ' ph-no-capture'}
                  required
                  value={sbomBranch}
                  onChange={(e) => setSbomBranch(e.target.value)}
                />
              </Field>
            </div>
            <Button
              type="submit"
              variant="primary"
              busy={sbomAction.busy}
              busyLabel="Exporting..."
              disabled={!sbomRepo.trim() || !sbomBranch.trim()}
            >
              <DownloadSimple size={16} aria-hidden="true" />
              Download SBOM JSON
            </Button>
          </form>
          {sbomError ? (
            <p role="alert" className="text-sm text-danger">
              {sbomError}
            </p>
          ) : null}
          {sbomAction.feedback}
          {lastSbom ? (
            <p className="font-mono text-xs text-muted">
              Last export: {lastSbom.repo}@{lastSbom.branch}
              {lastSbom.commit ? ' (' + shortCommit(lastSbom.commit) + ')' : ''} /{' '}
              {lastSbom.components} components
            </p>
          ) : null}
        </section>
      ) : null}
    </div>
  );
}

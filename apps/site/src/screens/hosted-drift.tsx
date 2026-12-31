// Hosted drift & activity sources (hosted.baselines_list/baseline_set, sources.list/catalog).
// Manage declarative expected baselines across Supabase Auth, Netlify headers and CSP,
// Cloudflare Access, Stripe webhooks and GitHub branch protection, plus inspect live catalog sources.
import { ArrowClockwise, Play, Plus } from '@phosphor-icons/react';
import { type FormEvent, type ReactNode, useId, useState } from 'react';
import { z } from 'zod';
import { pageOf } from '../api.js';
import { label } from '../enums.js';
import { countsShown, formatTime, prettyJson } from '../format.js';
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
import { isValidIdentifier, isValidPublicHttpsUrl } from './form-validation.js';
import { KpiStrip, StatusPill, kpi, safeJsonParse } from './parity-ui.js';
import {
  type MonitorSourceStatus,
  desktopFeedCheckResponseSchema,
  desktopFeedTone,
  desktopFeedsListSchema,
  desktopManifestPill,
  monitorSourcesKpi,
  monitorSourcesSchema,
  githubMatchMeta,
  groupMonitorViews,
  parseDesktopSnapshot,
} from './desktop-feeds-api.js';
import './parity.css';

const PROVIDERS = [
  'supabase_auth',
  'netlify_headers',
  'cloudflare_access',
  'stripe_webhooks',
  'github_branch_protection',
] as const;

const baselineSchema = z.object({
  id: z.guid(),
  provider: z.enum(PROVIDERS),
  target_key: z.string(),
  target_url: outside.nullable(),
  expected: outside,
  enabled: z.boolean(),
  asset_key: z.string().nullable(),
  updated_at: z.string(),
  latest_check: z
    .object({
      id: z.guid(),
      status: z.enum(['passed', 'drifted', 'not_run', 'error']),
      diffs: outside,
      error: outside.nullable(),
      checked_at: z.string(),
    })
    .nullable(),
});

const sourcesListSchema = z.object({
  as_of: z.string(),
  items: z.array(
    z.object({
      action: z.string(),
      events: z.string(),
      sources: z.int(),
      latest: z.string(),
      recent: z.boolean(),
    })
  ),
  telemetry: z.array(
    z.object({
      events: z.string(),
      latest: z.string(),
      recent: z.boolean(),
      service: z.string(),
    })
  ),
  more_telemetry: z.boolean(),
});

const catalogSchema = z.object({
  configured: z.boolean(),
  source: z.string().nullable(),
  repo: z.string().nullable(),
  branch: z.string().nullable(),
  taken_at: z.string().nullable(),
  run_at: z.string().nullable(),
  outcome: z.string().nullable(),
  error_class: z.string().nullable(),
  counts: z.record(z.string(), z.unknown()),
  object: outside.nullable(),
});

function driftTone(status: string | undefined): 'go' | 'stop' | 'warn' | 'neutral' {
  if (status === 'passed') return 'go';
  if (status === 'drifted' || status === 'error') return 'stop';
  if (status === 'not_run') return 'warn';
  return 'neutral';
}

export function HostedDriftScreen(): ReactNode {
  const { api, account, analytics } = useApp();
  const isAdmin = account.role === 'admin';
  const [view, setView] = useState<'drift' | 'sources'>('drift');
  const [provider, setProvider] = useState('');
  const [cursors, setCursors] = useState<string[]>([]);

  // Baseline dialog
  const [dialogOpen, setDialogOpen] = useState(false);
  const [bProvider, setBProvider] = useState<(typeof PROVIDERS)[number]>('netlify_headers');
  const [bKey, setBKey] = useState('');
  const [bUrl, setBUrl] = useState('');
  const [bExpected, setBExpected] = useState('{\n  "require_csp": true\n}');
  const [bEnabled, setBEnabled] = useState(true);
  const [jsonError, setJsonError] = useState('');

  const filterProvId = useId();
  const formProvId = useId();
  const formKeyId = useId();
  const formUrlId = useId();
  const formExpId = useId();
  const action = useAction();
  const baselineAction = useAction();
  const desktopAction = useAction();
  const [checkingAppKey, setCheckingAppKey] = useState<string | null>(null);

  const cursor = cursors.at(-1);
  const query = {
    ...(provider ? { provider } : {}),
    ...(cursor ? { cursor } : {}),
    limit: 25,
  };
  const baselines = useLoad(
    () => api.call('hosted.baselines_list', query, pageOf(baselineSchema)),
    JSON.stringify(query)
  );
  const desktopFeeds = useLoad(
    () => api.call('desktop_feeds.list', {}, desktopFeedsListSchema),
    account.id
  );
  const sources = useLoad(() => api.call('sources.list', {}, sourcesListSchema), account.id);
  const catalog = useLoad(() => api.call('sources.catalog', {}, catalogSchema), account.id);
  const monitorSources = useLoad(
    () => api.call('sources.monitor', {}, monitorSourcesSchema),
    account.id
  );

  const baselineItems = baselines.data?.items ?? [];
  const driftedCount = baselineItems.filter((b) => b.latest_check?.status === 'drifted').length;
  const desktopFeedItems = desktopFeeds.data?.items ?? [];
  const desktopDriftedCount = desktopFeedItems.filter(
    (feed) => feed.last_status === 'drifted' || feed.last_status === 'error'
  ).length;
  const desktopOkCount = desktopFeedItems.filter((feed) => feed.last_status === 'ok').length;
  const multiEnvSources = monitorSources.data?.sources ?? [];
  const configuredMultiSources = multiEnvSources.filter((src) => src.configured);
  // With no configured source, the older single catalog decides between its outcome and Off.
  const monitorState = monitorSourcesKpi(configuredMultiSources, catalog.data, label);
  const sourcesKpi = kpi(
    monitorSources.data !== null && (configuredMultiSources.length > 0 || catalog.data !== null),
    monitorState.value,
    monitorState.tone
  );

  function triggerDesktopCheck(appKey?: string): void {
    const key = appKey ?? '__all__';
    setCheckingAppKey(key);
    desktopAction.run(async () => {
      try {
        const res = await api.call(
          'desktop_feeds.check',
          appKey === undefined ? {} : { app_key: appKey },
          desktopFeedCheckResponseSchema
        );
        desktopFeeds.reload();
        if (res.job.deduplicated) {
          return appKey
            ? `Integrity check for ${appKey} is already queued.`
            : 'Desktop release feed integrity check is already queued.';
        }
        return appKey
          ? `Queued integrity check for ${appKey}.`
          : 'Queued integrity check for all desktop release feeds.';
      } finally {
        setCheckingAppKey((current) => (current === key ? null : current));
      }
    });
  }

  function openBaselineDialog(): void {
    setJsonError('');
    baselineAction.reset();
    setDialogOpen(true);
  }

  function closeBaselineDialog(): void {
    if (baselineAction.busy) return;
    setJsonError('');
    baselineAction.reset();
    setDialogOpen(false);
  }

  function saveBaseline(event: FormEvent): void {
    event.preventDefault();
    setJsonError('');
    const target_key = bKey.trim();
    if (!target_key) {
      setJsonError('Enter a target key identifier (for example ops-site-headers).');
      return;
    }
    if (!isValidIdentifier(target_key)) {
      setJsonError(
        'Target key may contain only letters, numbers, and . _ : / @ + # ~ = - without spaces.'
      );
      return;
    }
    const trimmedUrl = bUrl.trim();
    if (trimmedUrl && !isValidPublicHttpsUrl(trimmedUrl, false)) {
      setJsonError(
        'Target URL must be a public HTTPS URL (localhost, private IPs, and plain HTTP are blocked).'
      );
      return;
    }
    const parsed = safeJsonParse(bExpected);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      setJsonError('Expected configuration must be a valid JSON object.');
      return;
    }
    baselineAction.run(async () => {
      await api.call(
        'hosted.baseline_set',
        {
          provider: bProvider,
          target_key,
          target_url: trimmedUrl ? trimmedUrl : null,
          expected: parsed as Record<string, unknown>,
          enabled: bEnabled,
        },
        z.object({ created: z.boolean() })
      );
      setDialogOpen(false);
      setBKey('');
      setBUrl('');
      baselines.reload();
      action.announce(`Saved baseline ${target_key}.`);
    });
  }

  return (
    <div className="parity-page">
      <ScreenHeader title="Hosted drift & sources">
        <Button
          onClick={() => {
            baselines.reload();
            desktopFeeds.reload();
            sources.reload();
            catalog.reload();
            monitorSources.reload();
          }}
          busy={
            baselines.loading ||
            desktopFeeds.loading ||
            sources.loading ||
            catalog.loading ||
            monitorSources.loading
          }
        >
          <ArrowClockwise size={16} aria-hidden="true" />
          Refresh
        </Button>
        {isAdmin ? (
          <>
            <Button
              busy={action.busy}
              onClick={() =>
                action.run(async () => {
                  await api.call(
                    'scans.launch',
                    { kind: 'hosted_drift' },
                    z.object({ jobs: z.array(z.unknown()) })
                  );
                  return 'Queued hosted drift check.';
                })
              }
            >
              <Play size={15} aria-hidden="true" />
              Run drift check
            </Button>
            <Button variant="primary" onClick={openBaselineDialog}>
              <Plus size={16} aria-hidden="true" />
              Set baseline
            </Button>
          </>
        ) : null}
      </ScreenHeader>

      {action.feedback}

      <KpiStrip
        label="Hosted drift and sources summary"
        items={[
          { term: 'Baselines', ...kpi(baselines.data !== null, baselineItems.length) },
          {
            term: 'Drifted',
            ...kpi(baselines.data !== null, driftedCount, driftedCount > 0 ? 'stop' : 'go'),
          },
          {
            term: 'Desktop feeds',
            ...kpi(
              desktopFeeds.data !== null,
              desktopFeedItems.length > 0 ? `${desktopOkCount}/${desktopFeedItems.length} OK` : '0',
              desktopDriftedCount > 0
                ? 'stop'
                : desktopOkCount > 0 && desktopOkCount === desktopFeedItems.length
                  ? 'go'
                  : 'neutral'
            ),
          },
          { term: 'Monitor sources', ...sourcesKpi },
        ]}
      />

      <div className="parity-segments" role="group" aria-label="Hosted drift and sources views">
        <button type="button" aria-pressed={view === 'drift'} onClick={() => setView('drift')}>
          Hosted baselines &amp; drift
        </button>
        <button type="button" aria-pressed={view === 'sources'} onClick={() => setView('sources')}>
          Activity sources &amp; live catalog
        </button>
      </div>

      {view === 'drift' ? (
        <div className="flex flex-col gap-4">
          <section className="parity-panel" aria-label="Hosted baselines">
            <div className="parity-filters">
              <div className="parity-field" style={{ maxWidth: 240 }}>
                <Field label="Provider" htmlFor={filterProvId}>
                  <select
                    id={filterProvId}
                    className={INPUT}
                    value={provider}
                    onChange={(e) => {
                      setProvider(e.target.value);
                      setCursors([]);
                    }}
                  >
                    <option value="">All providers</option>
                    {PROVIDERS.map((p) => (
                      <option key={p} value={p}>
                        {label(p)}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
            </div>

            <TableFrame label="Hosted configuration baselines">
              <thead>
                <tr>
                  <th scope="col" className={TH}>
                    Target
                  </th>
                  <th scope="col" className={TH}>
                    Provider
                  </th>
                  <th scope="col" className={TH}>
                    Drift status
                  </th>
                  <th scope="col" className={TH}>
                    Details
                  </th>
                  <th scope="col" className={TH}>
                    Checked
                  </th>
                </tr>
              </thead>
              <tbody className="ph-no-capture">
                <TableState
                  columns={5}
                  loading={baselines.loading && baselines.data === null}
                  error={
                    baselines.error ? (
                      <ErrorNotice
                        code={baselines.error}
                        surface="page"
                        capability="hosted.baselines_list"
                        analytics={analytics}
                      />
                    ) : null
                  }
                  empty={!baselines.loading && baselineItems.length === 0}
                  emptyText="No hosted configuration baselines defined yet. Add a baseline for Netlify headers and CSP, Supabase Auth, Cloudflare Access, Stripe webhooks or GitHub branch protection."
                />
                {baselineItems.map((b) => (
                  <tr key={b.id}>
                    <DataCell label="Target" className={TD}>
                      <div className="font-mono text-xs font-medium text-ink">{b.target_key}</div>
                      {b.target_url ? (
                        <div className="font-mono text-xs text-muted">
                          <Text value={b.target_url} />
                        </div>
                      ) : null}
                    </DataCell>
                    <DataCell label="Provider" className={TD}>
                      <StatusPill>{label(b.provider)}</StatusPill>
                    </DataCell>
                    <DataCell label="Status" className={TD}>
                      {!b.enabled ? (
                        <StatusPill>Disabled</StatusPill>
                      ) : b.latest_check ? (
                        <StatusPill tone={driftTone(b.latest_check.status)} dot>
                          {label(b.latest_check.status)}
                        </StatusPill>
                      ) : (
                        <StatusPill>Pending</StatusPill>
                      )}
                    </DataCell>
                    <DataCell label="Details" className={TD + ' text-xs'}>
                      {b.latest_check?.error ? (
                        <span className="text-danger">
                          <Text value={b.latest_check.error} />
                        </span>
                      ) : b.latest_check && b.latest_check.diffs.text !== '[]' ? (
                        <details>
                          <summary>View drift diffs</summary>
                          <pre className="parity-pre mt-1">
                            {prettyJson(b.latest_check.diffs.text)}
                          </pre>
                        </details>
                      ) : (
                        <details>
                          <summary className="text-muted">Expected baseline</summary>
                          <pre className="parity-pre mt-1">{prettyJson(b.expected.text)}</pre>
                        </details>
                      )}
                    </DataCell>
                    <DataCell label="Checked" className={TD + ' whitespace-nowrap text-xs'}>
                      {formatTime(b.latest_check?.checked_at ?? b.updated_at)}
                    </DataCell>
                  </tr>
                ))}
              </tbody>
            </TableFrame>

            <Pager
              canPrevious={cursors.length > 0}
              canNext={
                baselines.data?.next_cursor !== null && baselines.data?.next_cursor !== undefined
              }
              busy={baselines.loading}
              onPrevious={() => setCursors((prev) => prev.slice(0, -1))}
              onNext={() => {
                const next = baselines.data?.next_cursor;
                if (next) setCursors((prev) => [...prev, next]);
              }}
            />
          </section>

          <section className="parity-panel" aria-label="Desktop release feeds">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2>Desktop release feeds</h2>
                <p className="text-xs text-muted">
                  Continuous integrity verification of electron-updater manifests on{' '}
                  <code>downloads.example.com</code> against signed GitHub Releases and R2 artifact
                  lengths.
                </p>
              </div>
              {isAdmin ? (
                <Button
                  busy={desktopAction.busy && checkingAppKey === '__all__'}
                  disabled={desktopAction.busy}
                  onClick={() => triggerDesktopCheck()}
                >
                  <Play size={15} aria-hidden="true" />
                  Check all feeds
                </Button>
              ) : null}
            </div>

            {desktopAction.feedback}

            <TableFrame label="Desktop release update feeds">
              <thead>
                <tr>
                  <th scope="col" className={TH}>
                    Application
                  </th>
                  <th scope="col" className={TH}>
                    Live R2 version
                  </th>
                  <th scope="col" className={TH}>
                    GitHub release
                  </th>
                  <th scope="col" className={TH}>
                    Per-arch SHA-512
                  </th>
                  <th scope="col" className={TH}>
                    Last checked
                  </th>
                  {isAdmin ? (
                    <th scope="col" className={TH}>
                      Action
                    </th>
                  ) : null}
                </tr>
              </thead>
              <tbody className="ph-no-capture">
                <TableState
                  columns={isAdmin ? 6 : 5}
                  loading={desktopFeeds.loading && desktopFeeds.data === null}
                  error={
                    desktopFeeds.error ? (
                      <ErrorNotice
                        code={desktopFeeds.error}
                        surface="page"
                        capability="desktop_feeds.list"
                        analytics={analytics}
                      />
                    ) : null
                  }
                  empty={!desktopFeeds.loading && desktopFeedItems.length === 0}
                  emptyText="No desktop release feeds configured."
                />
                {desktopFeedItems.map((feed) => {
                  const snapshot = parseDesktopSnapshot(feed);
                  const ghMeta = githubMatchMeta(snapshot.githubStatus);
                  const liveVersion = feed.latest_check?.live_version ?? feed.last_version;
                  const hasDiffs =
                    feed.latest_check !== null && feed.latest_check.diffs.text !== '[]';
                  return (
                    <tr key={feed.id}>
                      <DataCell label="Application" className={TD}>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-xs font-medium text-ink">
                            {feed.app_key}
                          </span>
                          <StatusPill tone={desktopFeedTone(feed.last_status)} dot>
                            {label(feed.last_status)}
                          </StatusPill>
                        </div>
                        <div className="font-mono text-xs text-muted">{feed.feed_base_url}</div>
                      </DataCell>
                      <DataCell label="Live R2 version" className={TD + ' font-mono text-xs'}>
                        {liveVersion ? (
                          <div className="flex flex-col gap-0.5">
                            <span>
                              <Text value={liveVersion} />
                            </span>
                            {feed.last_version &&
                            feed.latest_check?.live_version &&
                            feed.latest_check.live_version.text !== feed.last_version.text ? (
                              <span className="text-danger">
                                Expected: <Text value={feed.last_version} />
                              </span>
                            ) : null}
                          </div>
                        ) : (
                          <span className="text-muted">Not checked</span>
                        )}
                      </DataCell>
                      <DataCell label="GitHub release" className={TD + ' text-xs'}>
                        <div className="flex flex-col items-start gap-1">
                          <StatusPill tone={ghMeta.tone} dot>
                            {ghMeta.label}
                          </StatusPill>
                          {feed.latest_check?.github_release_tag ? (
                            <span className="font-mono text-xs text-muted">
                              <Text value={feed.latest_check.github_release_tag} />
                            </span>
                          ) : null}
                        </div>
                      </DataCell>
                      <DataCell label="Per-arch SHA-512" className={TD + ' text-xs'}>
                        <ul className="flex flex-col gap-1">
                          {snapshot.manifests.map((m) => {
                            const pill = desktopManifestPill(m);
                            return (
                              <li key={m.file} className="flex flex-wrap items-center gap-1.5">
                                <code className="text-xs">{m.file}</code>
                                <StatusPill tone={pill.tone}>{pill.label}</StatusPill>
                              </li>
                            );
                          })}
                        </ul>
                        {hasDiffs && feed.latest_check ? (
                          <details className="mt-1">
                            <summary className="cursor-pointer text-danger">View diffs</summary>
                            <pre className="parity-pre mt-1">
                              {prettyJson(feed.latest_check.diffs.text)}
                            </pre>
                          </details>
                        ) : null}
                      </DataCell>
                      <DataCell label="Last checked" className={TD + ' whitespace-nowrap text-xs'}>
                        {feed.last_checked_at ? formatTime(feed.last_checked_at) : 'Never'}
                      </DataCell>
                      {isAdmin ? (
                        <DataCell label="Action" className={TD}>
                          <Button
                            aria-label={`Check now (${feed.app_key})`}
                            disabled={desktopAction.busy || !feed.enabled}
                            busy={desktopAction.busy && checkingAppKey === feed.app_key}
                            busyLabel="Checking..."
                            onClick={() => triggerDesktopCheck(feed.app_key)}
                          >
                            <Play size={14} aria-hidden="true" />
                            Check now
                          </Button>
                        </DataCell>
                      ) : null}
                    </tr>
                  );
                })}
              </tbody>
            </TableFrame>
          </section>
        </div>
      ) : (
        <div className="flex flex-col gap-4">
          <section className="parity-panel" aria-label="Monitor multi-environment sources">
            <h2>Monitor live sources &amp; security_monitor views</h2>
            {monitorSources.error ? (
              <ErrorNotice
                code={monitorSources.error}
                surface="page"
                capability="sources.monitor"
                analytics={analytics}
              />
            ) : multiEnvSources.length > 0 ? (
              <div className="grid gap-4 md:grid-cols-2">
                {multiEnvSources.map((src) => (
                  <MonitorSourceCard key={src.source} source={src} />
                ))}
              </div>
            ) : catalog.error ? (
              <ErrorNotice
                code={catalog.error}
                surface="page"
                capability="sources.catalog"
                analytics={analytics}
              />
            ) : catalog.data ? (
              <div className="flex flex-col gap-2 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <StatusPill tone={catalog.data.configured ? 'go' : 'neutral'} dot>
                    {catalog.data.configured ? 'Configured' : 'Not configured'}
                  </StatusPill>
                  {catalog.data.outcome ? (
                    <StatusPill
                      tone={
                        catalog.data.outcome === 'read'
                          ? 'go'
                          : catalog.data.outcome === 'failed'
                            ? 'stop'
                            : 'warn'
                      }
                    >
                      {label(catalog.data.outcome)}
                    </StatusPill>
                  ) : null}
                  {catalog.data.repo ? (
                    <span className="font-mono text-xs text-muted">
                      {catalog.data.repo}@{catalog.data.branch ?? 'main'}
                    </span>
                  ) : null}
                </div>
                {catalog.data.error_class ? (
                  <p role="alert" className="text-xs text-danger">
                    Catalog read error: {label(catalog.data.error_class)}
                    {catalog.data.run_at ? ` (${formatTime(catalog.data.run_at)})` : ''}.
                  </p>
                ) : null}
                {(() => {
                  const entries = countsShown(
                    Object.fromEntries(
                      Object.entries(catalog.data.counts).filter(
                        (entry): entry is [string, number] => typeof entry[1] === 'number'
                      )
                    )
                  );
                  return entries.length > 0 ? (
                    <div className="flex flex-wrap gap-2">
                      {entries.map(([k, v]) => (
                        <StatusPill key={k}>
                          {k}: {v}
                        </StatusPill>
                      ))}
                    </div>
                  ) : null;
                })()}
                {catalog.data.taken_at ? (
                  <p className="text-xs text-muted">
                    Snapshot taken {formatTime(catalog.data.taken_at)}
                    {catalog.data.run_at ? ` / Last run ${formatTime(catalog.data.run_at)}` : ''}
                  </p>
                ) : (
                  <p className="text-xs text-muted">
                    Connect read-only staging and production security_monitor databases in the
                    scanner to stream all 27 views and cross-check live Postgres grants and RLS
                    rules.
                  </p>
                )}
              </div>
            ) : null}
          </section>

          <section className="parity-panel" aria-label="Recorded activity actions">
            <h2>Activity sources &amp; telemetry</h2>
            <TableFrame label="Activity actions">
              <thead>
                <tr>
                  <th scope="col" className={TH}>
                    Action
                  </th>
                  <th scope="col" className={TH}>
                    Events
                  </th>
                  <th scope="col" className={TH}>
                    Sources
                  </th>
                  <th scope="col" className={TH}>
                    Freshness
                  </th>
                  <th scope="col" className={TH}>
                    Latest
                  </th>
                </tr>
              </thead>
              <tbody>
                <TableState
                  columns={5}
                  loading={sources.loading && sources.data === null}
                  error={
                    sources.error ? (
                      <ErrorNotice
                        code={sources.error}
                        surface="page"
                        capability="sources.list"
                        analytics={analytics}
                      />
                    ) : null
                  }
                  empty={!sources.loading && (sources.data?.items.length ?? 0) === 0}
                  emptyText="No activity events have been ingested yet."
                />
                {(sources.data?.items ?? []).map((item) => (
                  <tr key={item.action}>
                    <DataCell label="Action" className={TD + ' font-mono text-xs'}>
                      {item.action}
                    </DataCell>
                    <DataCell label="Events" className={TD + ' font-mono text-xs'}>
                      {item.events}
                    </DataCell>
                    <DataCell label="Sources" className={TD + ' font-mono text-xs'}>
                      {item.sources}
                    </DataCell>
                    <DataCell label="Freshness" className={TD}>
                      <StatusPill tone={item.recent ? 'go' : 'neutral'} dot>
                        {item.recent ? 'Recent' : 'Older'}
                      </StatusPill>
                    </DataCell>
                    <DataCell label="Latest" className={TD + ' whitespace-nowrap text-xs'}>
                      {formatTime(item.latest)}
                    </DataCell>
                  </tr>
                ))}
              </tbody>
            </TableFrame>

            <h3 className="text-sm font-medium text-ink">OpenTelemetry services (24h)</h3>
            <TableFrame label="Telemetry services">
              <thead>
                <tr>
                  <th scope="col" className={TH}>
                    Service
                  </th>
                  <th scope="col" className={TH}>
                    Events
                  </th>
                  <th scope="col" className={TH}>
                    Freshness
                  </th>
                  <th scope="col" className={TH}>
                    Latest
                  </th>
                </tr>
              </thead>
              <tbody className="ph-no-capture">
                <TableState
                  columns={4}
                  loading={sources.loading && sources.data === null}
                  error={sources.error ? 'Telemetry sources could not be loaded.' : null}
                  empty={sources.data?.telemetry.length === 0}
                  emptyText="No OpenTelemetry service activity in the last 24 hours."
                />
                {(sources.data?.telemetry ?? []).map((item) => (
                  <tr key={item.service}>
                    <DataCell label="Service" className={TD + ' font-mono text-xs'}>
                      {item.service}
                    </DataCell>
                    <DataCell label="Events" className={TD + ' font-mono text-xs'}>
                      {item.events}
                    </DataCell>
                    <DataCell label="Freshness" className={TD}>
                      <StatusPill tone={item.recent ? 'go' : 'neutral'} dot>
                        {item.recent ? 'Recent' : 'Older'}
                      </StatusPill>
                    </DataCell>
                    <DataCell label="Latest" className={TD + ' whitespace-nowrap text-xs'}>
                      {formatTime(item.latest)}
                    </DataCell>
                  </tr>
                ))}
              </tbody>
            </TableFrame>
            {sources.data?.more_telemetry ? (
              <p className="text-xs text-muted">
                Showing the 25 most recent OpenTelemetry services. Open Events to search other
                collectors.
              </p>
            ) : null}
          </section>
        </div>
      )}

      <Dialog
        open={dialogOpen}
        title="Set hosted configuration baseline"
        onClose={closeBaselineDialog}
      >
        <form className="flex flex-col gap-3" onSubmit={saveBaseline}>
          <Field label="Provider" htmlFor={formProvId}>
            <select
              id={formProvId}
              className={INPUT}
              value={bProvider}
              onChange={(e) => setBProvider(e.target.value as (typeof PROVIDERS)[number])}
            >
              {PROVIDERS.map((p) => (
                <option key={p} value={p}>
                  {label(p)}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Target key" htmlFor={formKeyId} hint="Identifier, e.g. ops-site-headers">
            <input
              id={formKeyId}
              className={INPUT + ' ph-no-capture'}
              required
              value={bKey}
              onChange={(e) => setBKey(e.target.value)}
            />
          </Field>
          <Field label="Target URL (optional HTTPS)" htmlFor={formUrlId}>
            <input
              id={formUrlId}
              className={INPUT + ' ph-no-capture'}
              placeholder="https://ops.example.com"
              value={bUrl}
              onChange={(e) => setBUrl(e.target.value)}
            />
          </Field>
          <Field label="Expected configuration (JSON object)" htmlFor={formExpId}>
            <textarea
              id={formExpId}
              className={INPUT + ' ph-no-capture font-mono text-xs py-2'}
              rows={5}
              value={bExpected}
              onChange={(e) => setBExpected(e.target.value)}
            />
          </Field>
          <label className="inline-flex cursor-pointer items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={bEnabled}
              onChange={(e) => setBEnabled(e.target.checked)}
            />
            <span>Baseline enabled</span>
          </label>
          {jsonError ? (
            <p role="alert" className="text-sm text-danger">
              {jsonError}
            </p>
          ) : null}
          {baselineAction.feedback}
          <div className="flex justify-end gap-2 pt-2">
            <Button disabled={baselineAction.busy} onClick={closeBaselineDialog}>
              Cancel
            </Button>
            <Button
              type="submit"
              variant="primary"
              busy={baselineAction.busy}
              busyLabel="Saving..."
            >
              Save baseline
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  );
}

function MonitorSourceCard({ source }: { source: MonitorSourceStatus }): ReactNode {
  const groups = groupMonitorViews(source.views);
  const liveCount = source.views.filter(
    (v) => !v.missing && v.error_class === null && v.last_collected_at !== null
  ).length;
  const catalogEntries = countsShown(source.catalog_counts);

  return (
    <article
      className="ph-no-capture flex flex-col gap-3 rounded-lg border border-line bg-surface p-4"
      aria-label={`Monitor source ${source.source}`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="font-mono text-sm font-semibold text-ink">{source.source}</h3>
          {source.label ? (
            <StatusPill tone={source.label === 'production' ? 'signal' : 'neutral'}>
              {label(source.label)}
            </StatusPill>
          ) : null}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <StatusPill tone={source.configured ? 'go' : 'neutral'} dot>
            {source.configured ? 'Configured' : 'Inactive'}
          </StatusPill>
          {source.last_outcome ? (
            <StatusPill
              tone={
                source.last_outcome === 'collected'
                  ? 'go'
                  : source.last_outcome === 'failed'
                    ? 'stop'
                    : 'warn'
              }
            >
              {label(source.last_outcome)}
            </StatusPill>
          ) : null}
          {source.tls ? (
            <StatusPill tone={source.tls === 'verify-full' ? 'go' : 'warn'}>
              TLS: {source.tls}
            </StatusPill>
          ) : null}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted">
        {source.catalog_repo ? (
          <span className="font-mono">
            {source.catalog_repo}@{source.catalog_branch ?? 'main'}
          </span>
        ) : null}
        <span>
          {liveCount}/{source.views.length} views live
        </span>
        {source.last_run_at ? <span>Last run {formatTime(source.last_run_at)}</span> : null}
      </div>

      {source.last_error_class ? (
        <p role="alert" className="text-xs text-danger">
          Collection error: {label(source.last_error_class)}
        </p>
      ) : null}
      {source.catalog_error_class ? (
        <p role="alert" className="text-xs text-danger">
          Catalog read error: {label(source.catalog_error_class)}
          {source.catalog_run_at ? ` (${formatTime(source.catalog_run_at)})` : ''}.
        </p>
      ) : null}

      {catalogEntries.length > 0 ? (
        <div className="flex flex-wrap gap-1.5">
          {catalogEntries.map(([k, v]) => (
            <StatusPill key={k}>
              {k}: {v}
            </StatusPill>
          ))}
        </div>
      ) : null}

      <div className="flex flex-col gap-2 border-t border-line pt-2">
        {groups.map((grp) => (
          <details key={grp.group} open={grp.group !== 'telemetry'}>
            <summary className="flex cursor-pointer flex-wrap items-center justify-between gap-2 text-xs font-medium text-ink">
              <span>
                {grp.label} ({grp.views.length})
              </span>
              <span className="flex items-center gap-1.5 text-muted">
                <span>{grp.live} live</span>
                {grp.missing > 0 ? (
                  <span className="text-[var(--status-warn)]">{grp.missing} missing</span>
                ) : null}
                {grp.failed > 0 ? <span className="text-danger">{grp.failed} failed</span> : null}
              </span>
            </summary>
            <ul className="mt-1.5 flex flex-col gap-1 pl-2 text-xs">
              {grp.views.map((view) => {
                const statusTone = view.missing
                  ? 'warn'
                  : view.error_class !== null
                    ? 'stop'
                    : view.last_collected_at !== null
                      ? 'go'
                      : 'neutral';
                const statusText = view.missing
                  ? 'Missing'
                  : view.error_class !== null
                    ? label(view.error_class)
                    : view.last_collected_at !== null
                      ? 'Live'
                      : 'Pending';
                return (
                  <li
                    key={view.view}
                    className="flex flex-wrap items-center justify-between gap-2 border-b border-line/50 py-0.5 last:border-b-0"
                  >
                    <code className="text-xs text-ink">{view.view}</code>
                    <span className="flex items-center gap-2 text-muted">
                      {view.rows_read_total !== '0' ? (
                        <span className="font-mono tabular-nums">{view.rows_read_total} rows</span>
                      ) : null}
                      {view.lag_seconds !== null && view.lag_seconds > 0 ? (
                        <span className="font-mono tabular-nums">{view.lag_seconds}s lag</span>
                      ) : null}
                      <StatusPill tone={statusTone}>{statusText}</StatusPill>
                    </span>
                  </li>
                );
              })}
            </ul>
          </details>
        ))}
      </div>
    </article>
  );
}

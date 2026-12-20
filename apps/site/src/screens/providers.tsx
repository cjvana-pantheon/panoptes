import { useId, useState, type ReactNode } from 'react';
import { PROVIDER_NAMES } from '@panoptes/core/providers';
import { formatTime } from '../format.js';
import { clientOrigin, privateConnectionUnavailable } from '../client-origin.js';
import { label } from '../enums.js';
import { useLoad } from '../load.js';
import { navigate } from '../navigation.js';
import { Broadcast, ArrowUpRight } from '@phosphor-icons/react';
import { Button, ErrorNotice, Link, ScreenHeader, Text, useApp } from '../ui.js';
import { activitySchema, feedsSchema, historySchema, type Feed } from './providers-schema.js';
import { useListState } from './workflow-ui.js';
import { alertHistory, alertSelection } from './dependabot-schema.js';
import { DependabotAlerts, useSavedAlerts } from './dependabot.js';
import { AlertSinksPanel } from './alert-sinks-panel.js';
import { OidcSettingsPanel } from './oidc-settings-panel.js';
import { StatusPill } from './parity-ui.js';
import './parity.css';
import './parity-v2.css';

type ProviderCategory = 'all' | 'cloud' | 'scm' | 'identity' | 'observability';

export const PROVIDER_SETUP_GUIDE: Record<
  Feed['provider'],
  { category: Exclude<ProviderCategory, 'all'>; envVars: string }
> = {
  aws: { category: 'cloud', envVars: 'PANOPTES_PROVIDER_AWS_ACCOUNTS, PANOPTES_AWS_CREDS_FILE' },
  gcp: { category: 'cloud', envVars: 'PANOPTES_PROVIDER_GCP_PROJECTS, PANOPTES_GCP_SA_FILE' },
  azure: {
    category: 'cloud',
    envVars: 'PANOPTES_PROVIDER_AZURE_TENANTS, PANOPTES_AZURE_CREDS_FILE',
  },
  cloudflare: {
    category: 'cloud',
    envVars: 'PANOPTES_PROVIDER_CLOUDFLARE_ACCOUNT, PANOPTES_PROVIDER_CLOUDFLARE_TOKEN',
  },
  github: {
    category: 'scm',
    envVars: 'PANOPTES_PROVIDER_GITHUB_REPOS, PANOPTES_PROVIDER_GITHUB_TOKEN',
  },
  dependabot: {
    category: 'scm',
    envVars: 'PANOPTES_PROVIDER_DEPENDABOT_REPOS (read-only snapshot sync)',
  },
  gitlab: {
    category: 'scm',
    envVars: 'PANOPTES_PROVIDER_GITLAB_PROJECTS, PANOPTES_PROVIDER_GITLAB_TOKEN',
  },
  netlify: {
    category: 'scm',
    envVars: 'PANOPTES_PROVIDER_NETLIFY_SITES, PANOPTES_PROVIDER_NETLIFY_TOKEN',
  },
  vercel: {
    category: 'scm',
    envVars: 'PANOPTES_PROVIDER_VERCEL_PROJECTS, PANOPTES_PROVIDER_VERCEL_TOKEN',
  },
  okta: {
    category: 'identity',
    envVars: 'PANOPTES_PROVIDER_OKTA_ORG, PANOPTES_PROVIDER_OKTA_TOKEN',
  },
  auth0: {
    category: 'identity',
    envVars: 'PANOPTES_PROVIDER_AUTH0_DOMAIN, PANOPTES_PROVIDER_AUTH0_TOKEN',
  },
  google_workspace: {
    category: 'identity',
    envVars: 'PANOPTES_PROVIDER_GWORKSPACE_CUSTOMER, PANOPTES_PROVIDER_GWORKSPACE_SA_FILE',
  },
  supabase: {
    category: 'identity',
    envVars: 'PANOPTES_PROVIDER_SUPABASE_PROJECTS, PANOPTES_PROVIDER_SUPABASE_TOKEN',
  },
  sentry: {
    category: 'observability',
    envVars: 'PANOPTES_PROVIDER_SENTRY_ORG, PANOPTES_PROVIDER_SENTRY_TOKEN',
  },
  datadog: {
    category: 'observability',
    envVars: 'PANOPTES_PROVIDER_DATADOG_SITE, PANOPTES_PROVIDER_DATADOG_API_KEY',
  },
  stripe: {
    category: 'observability',
    envVars: 'PANOPTES_PROVIDER_STRIPE_KEY (restricted Events read key)',
  },
};

const providers: Record<Feed['provider'], { name: string; detail: string; access: string }> = {
  github: {
    name: 'GitHub',
    detail: 'Five latest deployment requests and their latest statuses',
    access: 'Repository selections and Deployments read',
  },
  dependabot: {
    name: 'Dependabot',
    detail: 'GitHub dependency alerts for this repository',
    access: 'Repository selection and read access to Dependabot alerts',
  },
  netlify: {
    name: 'Netlify',
    detail: 'Published deployment for each selected site',
    access: 'Site IDs and read access to site details',
  },
  cloudflare: {
    name: 'Cloudflare',
    detail: 'Account audit changes, excluding reads',
    access: 'Account ID and Audit Logs Read',
  },
  supabase: {
    name: 'Supabase',
    detail: 'Explicit sign-in failures in Auth logs',
    access: 'Project references and read access to logs',
  },
  stripe: {
    name: 'Stripe',
    detail: 'Refunds, disputes, subscription changes, failed invoices and app connections',
    access: 'Restricted key with Events read',
  },
  aws: {
    name: 'AWS CloudTrail',
    detail: 'IAM, KMS, S3 and security-group configuration changes',
    access: 'Read-only CloudTrail and IAM audit credentials file',
  },
  gcp: {
    name: 'GCP Audit Logs',
    detail: 'Admin activity and IAM policy audit entries',
    access: 'Read-only service account key file with Logging Viewer',
  },
  azure: {
    name: 'Azure / Entra ID',
    detail: 'Sign-in failures, MFA changes, conditional-access and RBAC edits',
    access: 'Read-only Entra ID audit credentials file',
  },
  gitlab: {
    name: 'GitLab',
    detail: 'Deployments, audit events, role changes and pipeline alerts',
    access: 'Project selections and read_api token',
  },
  vercel: {
    name: 'Vercel',
    detail: 'Production and preview deployments, team and env-var events',
    access: 'Project selections and read-only Vercel token',
  },
  okta: {
    name: 'Okta',
    detail: 'System Log sign-ins, MFA changes, role grants and key creations',
    access: 'Okta tenant domain and read-only System Log token',
  },
  auth0: {
    name: 'Auth0',
    detail: 'Tenant auth logs, brute-force blocks, admin grants and secret rotations',
    access: 'Auth0 tenant domain and read:logs token',
  },
  google_workspace: {
    name: 'Google Workspace',
    detail: 'Login, admin, OAuth token grant and external Drive sharing activity',
    access: 'Read-only service account file with Reports API scope',
  },
  sentry: {
    name: 'Sentry',
    detail: 'Organization audit logs, CSP report spikes, tokens and releases',
    access: 'Organization slug and read-only Sentry auth token',
  },
  datadog: {
    name: 'Datadog',
    detail: 'Audit log key/RBAC changes and read-only Cloud SIEM security signals',
    access: 'Datadog site with read-only API and application keys',
  },
};
const feedback: Record<NonNullable<Feed['last_error']>, string> = {
  invalid_setting: 'Check the target and matching read-only settings on the worker.',
  not_permitted: 'Verify the selected scope and its read permissions.',
  plan_required: 'The provider requires a different plan for this feed.',
  rate_limited: 'Requests are temporarily limited. Collection will retry automatically.',
  not_found: 'Check that the worker can see the selected resource.',
  http_error: 'The service returned an unexpected HTTP status.',
  unreachable: 'The worker could not reach the service in time.',
  too_large: 'The response exceeded 4 MiB. The checkpoint is unchanged.',
  malformed: 'The provider returned an unexpected result. The checkpoint is unchanged.',
  window_full: 'The interval exceeded the collection limit. The checkpoint is unchanged.',
};
const states: Record<Feed['state'], string> = {
  off: 'Off',
  pending: 'Waiting',
  current: 'Current',
  delayed: 'Catching up',
  stale: 'Stale',
  failed: 'Needs attention',
};
const deployments: Record<NonNullable<Feed['deployment_state']>, string> = {
  requested: 'Deployment requested',
  pending: 'Deployment in progress',
  failure: 'Deployment failed',
  success: 'Reported success',
  inactive: 'Inactive deployment',
  published: 'Published',
  unpublished: 'No published deploy',
};

function Revision({ feed }: { feed: Feed }): ReactNode {
  if (feed.deployment_state === null) return null;
  return (
    <div className="mt-3 flex min-w-0 flex-col gap-1 rounded-[var(--radius-control)] bg-sunken px-3 py-2 text-xs [overflow-wrap:anywhere]">
      <p className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
        <strong className={feed.deployment_state === 'failure' ? 'text-danger' : 'font-semibold'}>
          {feed.state === 'current' ? '' : 'Last known result. '}
          {deployments[feed.deployment_state]}
        </strong>
        {feed.deployment_environment && feed.deployment_environment !== 'other' ? (
          <span>{feed.deployment_environment}</span>
        ) : null}
        <span className="text-muted">{formatTime(feed.deployment_at)}</span>
      </p>
      {feed.commit_sha ? (
        <>
          <p className="ph-no-capture font-mono">
            <Text value={feed.commit_sha} />
          </p>
          <p className="text-muted">
            {feed.report_count === 0
              ? 'No submitted report matches this commit.'
              : feed.report_count === 1
                ? 'One submitted report matches this commit.'
                : `${feed.report_count} submitted reports match this commit.`}
          </p>
        </>
      ) : feed.deployment_state === 'published' ? (
        <p>Commit unavailable</p>
      ) : null}
      {feed.previous_sha ? (
        <p className="text-muted">
          Previous commit{' '}
          <span className="ph-no-capture font-mono">
            <Text value={feed.previous_sha} />
          </span>
        </p>
      ) : null}
    </div>
  );
}

function importSummary(provider: Feed['provider'], received: number, inserted: number): string {
  if (provider === 'dependabot')
    return `${received} ${received === 1 ? 'alert' : 'alerts'} received. ${inserted} new or changed.`;
  return `${inserted} new of ${received} eligible ${received === 1 ? 'event' : 'events'}.`;
}

function failureNote(provider: Feed['provider'], code: NonNullable<Feed['last_error']>): string {
  if (provider === 'dependabot' && ['unreachable', 'malformed', 'not_found'].includes(code))
    return 'Check the local sync and the worker. The desk could not read a current snapshot.';
  return feedback[code];
}

function feedNote(feed: Feed): string | null {
  const alerts = feed.provider === 'dependabot';
  if (feed.last_error) return failureNote(feed.provider, feed.last_error);
  if (feed.state === 'off') return providers[feed.provider].access + '.';
  if (feed.state === 'stale') return 'No successful read in the last 15 minutes. Check the worker.';
  if (feed.state === 'delayed')
    return alerts
      ? 'The latest snapshot is over 15 minutes old. Check the local sync.'
      : 'Earlier activity is still being imported.';
  return null;
}

function FeedRow({ feed, expanded }: { feed: Feed; expanded: boolean }): ReactNode {
  const id = useId();
  const info = providers[feed.provider];
  const isAlerts = feed.provider === 'dependabot';
  const note = feedNote(feed);
  const tone =
    feed.state === 'failed' || feed.state === 'stale'
      ? 'text-danger'
      : feed.state === 'current'
        ? 'text-success'
        : 'text-muted';
  return (
    <li className="min-w-0 px-4 py-3">
      <div className="flex flex-wrap items-start justify-between gap-x-3 gap-y-1">
        <div className="min-w-0 [overflow-wrap:anywhere]">
          <h3 id={id} className="text-sm font-semibold">
            {info.name}{' '}
            {feed.configured ? (
              <span className="ph-no-capture ml-1 font-normal">
                <Text value={feed.label} />
              </span>
            ) : null}
          </h3>
          <p className="mt-0.5 text-sm text-muted">{info.detail}</p>
        </div>
        <p className={'text-sm font-semibold ' + tone}>{states[feed.state]}</p>
      </div>
      {note ? <p className="mt-1 text-xs text-muted">{note}</p> : null}
      {feed.configured ? (
        <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
          <div className="flex min-w-0 flex-col gap-1 text-xs text-muted">
            {feed.last_ok_at ? (
              <>
                <p>
                  Last success {formatTime(feed.last_ok_at)}
                  {feed.collected_through && feed.collected_through !== feed.last_ok_at
                    ? ' / Through ' + formatTime(feed.collected_through)
                    : ''}
                </p>
                <p className="tabular-nums">
                  {importSummary(feed.provider, feed.last_received, feed.last_inserted)}{' '}
                  {feed.inserted_total}{' '}
                  {isAlerts ? (feed.inserted_total === '1' ? 'change' : 'changes') : 'added'} in
                  total.
                </p>
              </>
            ) : (
              <p>No successful read yet.</p>
            )}
            {feed.last_error ? <p>Next attempt after {formatTime(feed.next_attempt_at)}</p> : null}
            {feed.provider === 'supabase' && feed.state === 'current' && !feed.auth_context ? (
              <p>No recent failure identifies both an account and a network.</p>
            ) : null}
          </div>
          {isAlerts ? (
            <Button
              id={'toggle-' + feed.source}
              aria-expanded={expanded}
              aria-controls={expanded ? 'saved-alerts' : undefined}
              aria-labelledby={id + '-button ' + id}
              onClick={() =>
                navigate('/providers', {
                  state: expanded
                    ? {}
                    : alertHistory({ source: feed.source, state: 'open', pages: [] }),
                  replace: true,
                })
              }
            >
              <span id={id + '-button'}>
                {expanded ? 'Hide alerts' : 'View alerts'}
                <span className="sr-only"> for</span>
              </span>
            </Button>
          ) : (
            <Button
              aria-labelledby={id + '-button ' + id}
              onClick={() => navigate('/events', { state: { providerSource: feed.source } })}
            >
              <span id={id + '-button'}>
                View events<span className="sr-only"> for</span>
              </span>
            </Button>
          )}
        </div>
      ) : null}
      {isAlerts ? null : <Revision feed={feed} />}
    </li>
  );
}

export function ProvidersScreen(): ReactNode {
  const { api, analytics, account, cloudflareAccess } = useApp();
  const [category, setCategory] = useState<ProviderCategory>('all');
  const client = clientOrigin(cloudflareAccess);
  const selection = alertSelection(useListState());
  const coverage = useLoad(() => api.call('providers.list', {}, feedsSchema), 'provider-coverage', {
    keepOnReadFailure: true,
  });
  const history = useLoad(
    () => api.call('providers.history', {}, historySchema),
    'provider-history'
  );
  const activity = useLoad(
    () => api.call('sources.list', {}, activitySchema),
    'application-coverage'
  );
  const feeds = coverage.data?.items ?? [];
  const configured = feeds.filter((f) => f.configured);
  const selectedFeed = configured.find(
    (feed) => feed.provider === 'dependabot' && feed.source === selection?.source
  );
  const alerts = useSavedAlerts(selectedFeed ? selection : null);
  function refreshFeeds() {
    coverage.reload();
    history.reload();
    if (selectedFeed) alerts.reload();
  }
  const current = feeds.filter((f) => f.state === 'current');
  const ordered = [...feeds].sort((a, b) => Number(a.state === 'off') - Number(b.state === 'off'));
  const catalogProviders = PROVIDER_NAMES.filter(
    (name) => category === 'all' || PROVIDER_SETUP_GUIDE[name].category === category
  );
  const feedsByProvider = new Set(feeds.map((f) => f.provider));
  const missingCatalogProviders = catalogProviders.filter((name) => !feedsByProvider.has(name));
  const summary = configured.length
    ? `${current.length} of ${configured.length} configured feeds are current. The worker normally polls every five minutes.`
    : feeds.some((f) => f.last_error === 'invalid_setting')
      ? 'No feeds can start. Review the worker settings.'
      : 'No feeds are configured. Set read-only access on the worker to start collecting.';
  return (
    <div className="flex flex-col gap-5">
      <ScreenHeader title="Integrations">
        <Button
          onClick={() => {
            refreshFeeds();
            activity.reload();
          }}
          busy={
            coverage.loading ||
            history.loading ||
            activity.loading ||
            (!!selectedFeed && alerts.loading)
          }
          busyLabel="Refreshing..."
        >
          Refresh
        </Button>
      </ScreenHeader>
      <section aria-labelledby="provider-coverage" className="flex flex-col gap-2">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 id="provider-coverage" className="text-base font-semibold">
            Feed coverage
          </h2>
          {coverage.data ? (
            <p role="status" className="text-xs text-muted">
              As of {formatTime(coverage.data.as_of)}
            </p>
          ) : null}
        </div>
        {coverage.error ? (
          <ErrorNotice
            code={coverage.error}
            capability="providers.list"
            analytics={analytics}
            surface="page"
          />
        ) : null}
        {!coverage.data ? (
          coverage.loading ? (
            <p role="status">Loading coverage...</p>
          ) : null
        ) : feeds.length === 0 ? (
          <p className="text-sm text-muted">
            Waiting for the worker to report its provider settings.
          </p>
        ) : (
          <>
            <p className="text-sm text-muted">
              {coverage.error ? 'Showing the last known feed status.' : summary} Refresh reads
              stored results.
            </p>
            <ul className="divide-y divide-line rounded-[var(--radius-control)] border border-line bg-surface">
              {ordered.map((feed) => (
                <FeedRow key={feed.source} feed={feed} expanded={feed === selectedFeed} />
              ))}
            </ul>
            {configured.some((feed) => feed.provider !== 'dependabot') ? (
              <p className="text-xs text-muted">
                Activity starts with the previous hour. Deployments are snapshots. Only Netlify
                confirms publication. Matching reports may cover a single workspace.
              </p>
            ) : null}
          </>
        )}
      </section>
      {selection && selectedFeed ? (
        <DependabotAlerts
          key={selectedFeed.source}
          label={selectedFeed.label}
          selection={selection}
          page={alerts}
          refreshing={coverage.loading || history.loading}
          onRefresh={refreshFeeds}
        />
      ) : selection && coverage.data && !coverage.loading && !coverage.error ? (
        <p role="status" className="text-sm text-muted">
          This Dependabot feed is no longer available. Choose a configured feed to view alerts.
        </p>
      ) : null}
      <section aria-labelledby="provider-catalog" className="flex flex-col gap-2">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 id="provider-catalog" className="text-base font-semibold">
            Read-only feed catalog
          </h2>
          <span className="text-xs text-muted">
            All {PROVIDER_NAMES.length} read-only feeds start off by default
          </span>
        </div>
        <div className="parity-segments" role="group" aria-label="Filter feeds by category">
          {(
            [
              ['all', `All (${PROVIDER_NAMES.length})`],
              ['cloud', 'Cloud'],
              ['scm', 'SCM & deploy'],
              ['identity', 'Identity'],
              ['observability', 'Observability & billing'],
            ] as const
          ).map(([cat, title]) => (
            <button
              key={cat}
              type="button"
              aria-pressed={category === cat}
              onClick={() => setCategory(cat)}
            >
              {title}
            </button>
          ))}
        </div>
        {missingCatalogProviders.length > 0 ? (
          <ul className="divide-y divide-line rounded-[var(--radius-control)] border border-line bg-surface">
            {missingCatalogProviders.map((name) => (
              <li key={'catalog-' + name} className="min-w-0 px-4 py-3">
                <div className="flex flex-wrap items-start justify-between gap-x-3 gap-y-1">
                  <div className="min-w-0 [overflow-wrap:anywhere]">
                    <h3 className="text-sm font-semibold">{providers[name].name}</h3>
                    <p className="mt-0.5 text-sm text-muted">{providers[name].detail}</p>
                  </div>
                  <StatusPill tone="neutral">Off</StatusPill>
                </div>
                <p className="mt-1 text-xs text-muted [overflow-wrap:anywhere]">
                  {providers[name].access}. Configure{' '}
                  <code className="font-mono [overflow-wrap:anywhere]">
                    {PROVIDER_SETUP_GUIDE[name].envVars}
                  </code>{' '}
                  on the worker.
                </p>
              </li>
            ))}
          </ul>
        ) : null}
        <details className="rounded-[var(--radius-control)] border border-line bg-surface px-4 py-2 text-sm">
          <summary className="cursor-pointer py-1 font-medium text-accent">
            First-run setup guide for all 16 read-only feeds
          </summary>
          <ul className="mt-2 space-y-2 pb-2 text-xs text-muted">
            {PROVIDER_NAMES.map((name) => (
              <li key={name} className="[overflow-wrap:anywhere]">
                <strong className="text-ink">{providers[name].name}:</strong>{' '}
                {providers[name].access}.{' '}
                <code className="font-mono [overflow-wrap:anywhere]">
                  {PROVIDER_SETUP_GUIDE[name].envVars}
                </code>
              </li>
            ))}
          </ul>
        </details>
      </section>
      <AlertSinksPanel />
      <OidcSettingsPanel />
      <section aria-labelledby="application-activity" className="flex flex-col gap-2">
        <h2 id="application-activity" className="text-base font-semibold">
          Application events
        </h2>
        <p className="text-sm text-muted">
          Direct imports in the last 24 hours. Recent means an event occurred within 15 minutes.
        </p>
        {activity.error ? (
          <ErrorNotice
            code={activity.error}
            capability="sources.list"
            analytics={analytics}
            surface="page"
          />
        ) : !activity.data ? (
          <p role="status">Loading activity...</p>
        ) : activity.data.items.length === 0 ? (
          <p className="text-sm text-muted">No recent application events.</p>
        ) : (
          <ul className="divide-y divide-line rounded-[var(--radius-control)] border border-line bg-surface">
            {activity.data.items.map((item) => (
              <li
                key={item.action}
                className="flex flex-wrap items-baseline justify-between gap-2 px-4 py-2 text-sm"
              >
                <span>
                  {label(item.action)} <span className="text-muted">({item.events})</span>
                </span>
                <span className="text-xs text-muted">
                  {item.sources} {item.sources === 1 ? 'source' : 'sources'} /{' '}
                  {item.recent ? 'Recent' : 'Last seen'} {formatTime(item.latest)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>
      <section
        aria-labelledby="log-coverage"
        className="space-y-3 rounded-xl bg-surface border border-line p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 id="log-coverage" className="flex items-center gap-2 font-semibold tracking-tight">
            <Broadcast size={19} weight="duotone" className="text-accent" />
            OpenTelemetry logs
          </h2>
          {account.role === 'admin' ? (
            <Link
              to="/tokens"
              className="inline-flex min-h-9 items-center gap-1 text-sm font-medium text-accent hover:underline"
            >
              Manage API tokens <ArrowUpRight size={15} />
            </Link>
          ) : null}
        </div>
        <p className="text-sm text-muted">
          Structured activity received from your apps in the last 24 hours, grouped by service.
        </p>
        {activity.error ? (
          <p className="text-sm text-danger">Activity is unavailable. Refresh to retry.</p>
        ) : !activity.data ? (
          <p role="status" className="text-sm text-muted">
            Loading service activity...
          </p>
        ) : !activity.data.telemetry.length ? (
          <p className="text-sm text-muted">No recent OpenTelemetry activity.</p>
        ) : (
          <>
            <ul className="divide-y divide-line border-y border-line">
              {activity.data.telemetry.map((item) => (
                <li key={item.service} className="flex flex-wrap items-center gap-3 py-3 text-sm">
                  <span className="ph-no-capture font-medium min-w-0 flex-1 basis-40 [overflow-wrap:anywhere]">
                    {item.service}
                  </span>
                  <span className="text-xs text-muted">
                    {item.events} {item.events === '1' ? 'event' : 'events'} &middot;{' '}
                    {item.recent ? 'Recent' : 'Last seen'} {formatTime(item.latest)}
                  </span>
                  <Button
                    aria-label={'View events for ' + item.service}
                    onClick={() => navigate('/events', { state: { collector: item.service } })}
                  >
                    View events
                  </Button>
                </li>
              ))}
            </ul>
            {activity.data.more_telemetry ? (
              <p className="text-xs text-muted">
                Showing the 25 most recent services. Use Events to search other sources.
              </p>
            ) : null}
          </>
        )}
        <details className="text-sm">
          <summary className="cursor-pointer text-accent font-medium py-2">
            Connect a collector
          </summary>
          {!client ? (
            <p className="text-muted">{privateConnectionUnavailable}</p>
          ) : (
            <ol className="mt-2 list-decimal pl-5 text-muted leading-6 space-y-2 [overflow-wrap:anywhere]">
              {cloudflareAccess ? (
                <li>
                  Open the private connection from the collector host to the desk. Use port{' '}
                  {client.port} on both ends and keep the connection open.
                </li>
              ) : null}
              <li>
                Have an administrator create an OpenTelemetry logs token for the exact{' '}
                <code>service.name</code> of one application.
              </li>
              <li>
                Send OTLP/HTTP JSON to <code>{client.origin}/v1/logs</code> with the token in the
                Bearer authorization header. Keep the token on the collector.
              </li>
              <li>
                Include a timestamp and string attributes for <code>log.record.uid</code>,{' '}
                <code>activity.action</code>, <code>activity.actor.kind</code> and{' '}
                <code>activity.outcome</code>. Omit log bodies, identifiers and secrets. Refresh to
                check delivery.
              </li>
            </ol>
          )}
        </details>
      </section>
      <section aria-labelledby="collection-changes" className="flex flex-col gap-2">
        <h2 id="collection-changes" className="text-base font-semibold">
          Recent collection changes
        </h2>
        {history.error ? (
          <ErrorNotice
            code={history.error}
            capability="providers.history"
            analytics={analytics}
            surface="page"
          />
        ) : !history.data ? (
          <p role="status">Loading changes...</p>
        ) : history.data.items.length === 0 ? (
          <p className="text-sm text-muted">No imports or changes recorded yet.</p>
        ) : (
          <ol className="divide-y divide-line rounded-[var(--radius-control)] border border-line bg-surface">
            {history.data.items.map((entry, index) => {
              const feed = feeds.find((item) => item.source === entry.source);
              return (
                <li
                  key={index}
                  className="grid min-w-0 items-baseline gap-x-4 gap-y-1 px-4 py-2 text-sm sm:grid-cols-[minmax(0,1fr)_minmax(0,1.5fr)_auto]"
                >
                  <span className="[overflow-wrap:anywhere]">
                    {providers[entry.provider].name}{' '}
                    <span className="ph-no-capture text-muted">
                      {feed ? (
                        <Text value={feed.label} />
                      ) : (
                        <>
                          {coverage.data && !coverage.error ? 'Previous scope' : 'Unknown scope'}
                          {entry.provider === 'dependabot' &&
                          entry.source.startsWith('provider-dependabot-') ? (
                            <code> {entry.source.slice(-16)}</code>
                          ) : null}
                        </>
                      )}
                    </span>
                  </span>
                  <span className={entry.error ? 'text-danger' : ''}>
                    {entry.error
                      ? failureNote(entry.provider, entry.error)
                      : importSummary(entry.provider, entry.received, entry.inserted) +
                        (entry.revision_changed && entry.provider !== 'dependabot'
                          ? ' Deployment changed.'
                          : '')}
                  </span>
                  <time className="text-xs text-muted" dateTime={entry.at}>
                    {formatTime(entry.at)}
                  </time>
                </li>
              );
            })}
          </ol>
        )}
      </section>
    </div>
  );
}

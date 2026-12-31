// Cloud & K8s posture screen (/cloud-posture):
// Agentless read-only AWS, GCP, Azure CSPM/CWPP, Kubernetes KSPM, and authorized Host CIS
// posture dashboard with resource exposure inventory, failing checks, and remediation guidance.
import {
  ArrowClockwise,
  ArrowSquareOut,
  CloudCheck,
  Copy,
  Play,
  Plus,
  ShieldCheck,
} from '@phosphor-icons/react';
import { IDENTIFIER_PATTERN } from '@panoptes/core';
import type { CloudPostureProvider } from '@panoptes/core/parity-v2';
import { type FormEvent, type ReactNode, useId, useRef, useState } from 'react';
import { z } from 'zod';
import { SEVERITIES, label } from '../enums.js';
import { formatTime, prettyJson } from '../format.js';
import { useLoad } from '../load.js';
import {
  Button,
  DataCell,
  Dialog,
  ErrorNotice,
  Field,
  INPUT,
  Link,
  Mark,
  PrintBriefingHeader,
  ScreenHeader,
  TD,
  TH,
  TableFrame,
  TableState,
  Text,
  useApp,
} from '../ui.js';
import { useAction } from './workflow-ui.js';
import {
  KpiStrip,
  StatusPill,
  type Tone,
  copyTextSafely,
  onSelectableRowKeyDown,
} from './parity-ui.js';
import {
  CLOUD_ENVIRONMENTS,
  CLOUD_EXPOSURES,
  CLOUD_POSTURE_PROVIDERS,
  PARITY_V2_CAPABILITIES,
  POSTURE_CHECK_ENGINES,
  POSTURE_CHECK_STATUSES,
  type CloudAccountItem,
  type CloudResourceItem,
  type PostureCheckItem,
  cloudAccountsListSchema,
  cloudResourcesListSchema,
  isCapabilityNotWired,
  launchedScanJobsSchema,
  postureChecksListSchema,
} from './parity-v2-api.js';
import { EdrWorkspace } from './edr-workspace.js';
import './parity.css';
import './parity-v2.css';

const PROVIDER_META: Record<
  CloudPostureProvider,
  { name: string; scope: string; credsHint: string }
> = {
  aws: {
    name: 'AWS CSPM',
    scope: 'S3, EC2 IMDSv2, Security Groups, IAM MFA & keys',
    credsHint: 'Host read-only credentials via PANOPTES_AWS_CREDS_FILE.',
  },
  gcp: {
    name: 'GCP CSPM',
    scope: 'GCS public buckets, IAM bindings, VPC firewalls',
    credsHint: 'Host read-only service account via PANOPTES_GCP_SA_FILE.',
  },
  azure: {
    name: 'Azure CSPM',
    scope: 'Blob public access, NSGs, Entra ID / RBAC posture',
    credsHint: 'Host read-only credentials via PANOPTES_AZURE_CREDS_FILE.',
  },
  kubernetes: {
    name: 'Kubernetes KSPM',
    scope: 'Pod Security Restricted, RBAC wildcards, NetworkPolicies',
    credsHint: 'Repo manifests or read-only PANOPTES_SCANNER_K8S_KUBECONFIG_FILE.',
  },
  ssh_host: {
    name: 'Authorized Host CIS',
    scope: 'SSHD, Docker daemon CIS, sysctls, TLS & updates',
    credsHint: 'Off by default. Read-only forced-command SSH or signed host snapshot.',
  },
};

export interface ProviderPostureSummary {
  provider: CloudPostureProvider;
  accounts: number;
  passed: number;
  failed: number;
  warned: number;
  scorePct: number | null;
  status: 'pass' | 'warn' | 'fail' | 'not_run';
  lastScannedAt: string | null;
}

/** Computes honest per-provider posture scores. Unexecuted checks are never reported as pass. */
export function summarizeCloudPostureByProvider(
  accounts: readonly CloudAccountItem[],
  checks: readonly PostureCheckItem[]
): ProviderPostureSummary[] {
  const accountProvider = new Map(accounts.map((a) => [a.id, a.provider]));
  return CLOUD_POSTURE_PROVIDERS.map((provider) => {
    const providerAccounts = accounts.filter((a) => a.provider === provider);
    const providerChecks = checks.filter((c) => {
      if (c.cloud_account_id && accountProvider.get(c.cloud_account_id) === provider) return true;
      if (provider === 'kubernetes' && c.engine === 'kspm') return true;
      if (provider === 'ssh_host' && c.engine === 'host_cis') return true;
      return false;
    });
    const passed = providerChecks.filter((c) => c.status === 'pass').length;
    const failed = providerChecks.filter((c) => c.status === 'fail' || c.status === 'error').length;
    const warned = providerChecks.filter((c) => c.status === 'warn').length;
    const evaluated = passed + failed + warned;
    const scorePct = evaluated > 0 ? Math.round((passed / evaluated) * 100) : null;
    const hasErrorAccount = providerAccounts.some((a) => a.last_status === 'error');
    const status: ProviderPostureSummary['status'] =
      evaluated === 0
        ? hasErrorAccount
          ? 'fail'
          : 'not_run'
        : failed > 0
          ? 'fail'
          : warned > 0
            ? 'warn'
            : 'pass';
    const lastScannedAt =
      providerAccounts
        .map((a) => a.last_scanned_at)
        .filter((d): d is string => d !== null)
        .sort()
        .at(-1) ?? null;
    return {
      provider,
      accounts: providerAccounts.length,
      passed,
      failed,
      warned,
      scorePct,
      status,
      lastScannedAt,
    };
  });
}

export function postureTone(status: string): Tone {
  if (status === 'pass' || status === 'ok') return 'go';
  if (status === 'warn' || status === 'partial') return 'warn';
  if (status === 'fail' || status === 'error') return 'stop';
  return 'neutral';
}

export function exposureTone(exposure: string): Tone {
  if (exposure === 'public') return 'stop';
  if (exposure === 'authenticated') return 'warn';
  if (exposure === 'private') return 'go';
  return 'neutral';
}

/** Builds a clean, ASCII-only executive Markdown summary of cloud, K8s, and host posture. */
export function buildCloudPostureSummaryMarkdown(
  accounts: readonly CloudAccountItem[],
  resources: readonly CloudResourceItem[],
  checks: readonly PostureCheckItem[],
  generatedAtIso = new Date().toISOString()
): string {
  const summaries = summarizeCloudPostureByProvider(accounts, checks);
  const evaluated = checks.filter(
    (c) => c.status === 'pass' || c.status === 'fail' || c.status === 'warn' || c.status === 'error'
  );
  const passed = checks.filter((c) => c.status === 'pass').length;
  const failing = checks.filter((c) => c.status === 'fail' || c.status === 'error');
  const publicCount = resources.filter((r) => r.exposure === 'public').length;
  const crownJewels = resources.filter((r) => r.crown_jewel).length;
  const readiness =
    evaluated.length > 0 ? `${Math.round((passed / evaluated.length) * 100)}%` : 'Not run';

  const lines: string[] = [
    '# Panoptes Cloud & K8s Posture Summary',
    '',
    `- Generated (UTC): ${generatedAtIso}`,
    `- Posture score: ${readiness} (${passed} pass / ${failing.length} fail of ${evaluated.length} evaluated checks)`,
    `- Configured targets: ${accounts.length}`,
    `- Inventoried resources: ${resources.length} (${publicCount} public exposed, ${crownJewels} crown jewels)`,
    '',
    '## Provider Readiness',
    '',
  ];

  for (const item of summaries) {
    const meta = PROVIDER_META[item.provider];
    const score = item.scorePct !== null ? `${item.scorePct}% pass` : 'Not run';
    lines.push(
      `- **${meta.name}**: ${score} (${item.accounts} targets, ${item.failed} fail, ${item.warned} warn)`
    );
  }
  lines.push('');

  if (failing.length > 0) {
    lines.push('## Failing Posture Checks', '');
    for (const check of failing.slice(0, 15)) {
      lines.push(
        `- **[${label(check.severity)}]** \`${check.check_id}\` (${check.engine}): ${check.title.text}`
      );
    }
    if (failing.length > 15) {
      lines.push(`- ... and ${failing.length - 15} additional failing checks`);
    }
    lines.push('');
  }

  lines.push(
    '> Boundary notice: Agentless read-only CSPM, CWPP, KSPM, and authorized Host CIS summary. Unexecuted checks remain Not run.',
    ''
  );
  return lines.join('\n');
}

function defaultRemediation(check: PostureCheckItem): string {
  if (check.remediation?.text) return check.remediation.text;
  if (check.engine === 'kspm') {
    return 'Harden the Kubernetes workload spec to meet Pod Security Restricted defaults, remove wildcard RBAC verbs, and enforce explicit NetworkPolicies.';
  }
  if (check.engine === 'host_cis') {
    return 'Apply the CIS Linux and Docker daemon hardening baseline in configuration management, then re-collect a read-only host snapshot to verify.';
  }
  if (check.engine === 'trivy_config') {
    return 'Fix the misconfiguration in Infrastructure-as-Code templates, run Trivy config verification in CI, and reconcile the live environment.';
  }
  return 'Restrict public exposure or excessive IAM privileges using read-only reviewed IaC changes, then re-run the cloud posture scan to confirm remediation.';
}

type View = 'checks' | 'resources' | 'accounts' | 'edr';

export function CloudPostureScreen({ runtime = false }: { runtime?: boolean }): ReactNode {
  const { api, account, analytics } = useApp();
  const isAdmin = account.role === 'admin';
  const [view, setView] = useState<View>(runtime ? 'edr' : 'checks');

  // Check filters
  const [checkEngine, setCheckEngine] = useState('');
  const [checkStatus, setCheckStatus] = useState('fail');
  const [checkSeverity, setCheckSeverity] = useState('');
  const [checkSearch, setCheckSearch] = useState('');
  const [selectedCheckId, setSelectedCheckId] = useState<string | null>(null);

  // Resource filters
  const [resProvider, setResProvider] = useState('');
  const [resRegion, setResRegion] = useState('');
  const [resExposure, setResExposure] = useState('');
  const [crownJewelsOnly, setCrownJewelsOnly] = useState(false);
  const [selectedResourceId, setSelectedResourceId] = useState<string | null>(null);

  // Add account dialog state
  const [addOpen, setAddOpen] = useState(false);
  const [acctProvider, setAcctProvider] = useState<CloudPostureProvider>('aws');
  const [acctKey, setAcctKey] = useState('');
  const [acctName, setAcctName] = useState('');
  const [acctEnv, setAcctEnv] = useState<(typeof CLOUD_ENVIRONMENTS)[number]>('production');
  const [acctFormError, setAcctFormError] = useState<string | null>(null);

  const checkFilterRef = useRef<HTMLSelectElement>(null);
  const resFilterRef = useRef<HTMLSelectElement>(null);

  const engineId = useId();
  const statusId = useId();
  const sevId = useId();
  const checkSearchId = useId();
  const resProviderId = useId();
  const resRegionId = useId();
  const resExposureId = useId();
  const acctProviderId = useId();
  const acctKeyId = useId();
  const acctNameId = useId();
  const acctEnvId = useId();

  const action = useAction();
  const addAction = useAction();

  const accountsLoad = useLoad(
    () => api.call(PARITY_V2_CAPABILITIES.cloudAccountsList, {}, cloudAccountsListSchema),
    account.id
  );
  const resourcesLoad = useLoad(
    () =>
      api.call(PARITY_V2_CAPABILITIES.cloudResourcesList, { limit: 200 }, cloudResourcesListSchema),
    account.id
  );
  const checksLoad = useLoad(
    () => api.call(PARITY_V2_CAPABILITIES.cloudChecksList, { limit: 200 }, postureChecksListSchema),
    account.id
  );

  const notWired =
    isCapabilityNotWired(accountsLoad.error) &&
    isCapabilityNotWired(resourcesLoad.error) &&
    isCapabilityNotWired(checksLoad.error);

  const accounts = accountsLoad.data?.items ?? [];
  const resources = resourcesLoad.data?.items ?? [];
  const checks = checksLoad.data?.items ?? [];

  const providerSummaries = summarizeCloudPostureByProvider(accounts, checks);
  const evaluatedChecks = checks.filter(
    (c) => c.status === 'pass' || c.status === 'fail' || c.status === 'warn' || c.status === 'error'
  );
  const passedCount = checks.filter((c) => c.status === 'pass').length;
  const failingCount = checks.filter((c) => c.status === 'fail' || c.status === 'error').length;
  const publicResources = resources.filter((r) => r.exposure === 'public').length;
  const crownJewelResources = resources.filter((r) => r.crown_jewel).length;
  const overallReadiness =
    evaluatedChecks.length > 0
      ? `${Math.round((passedCount / evaluatedChecks.length) * 100)}%`
      : 'Not run';

  const checkQuery = checkSearch.trim().toLowerCase();
  const filteredChecks = checks.filter((c) => {
    if (checkEngine && c.engine !== checkEngine) return false;
    if (checkStatus && c.status !== checkStatus) return false;
    if (checkSeverity && c.severity !== checkSeverity) return false;
    if (
      checkQuery &&
      !c.check_id.toLowerCase().includes(checkQuery) &&
      !c.title.text.toLowerCase().includes(checkQuery)
    ) {
      return false;
    }
    return true;
  });
  const activeCheck =
    filteredChecks.find((c) => c.id === selectedCheckId) ?? filteredChecks[0] ?? null;

  const regions = Array.from(
    new Set(resources.map((r) => r.region?.text).filter((v): v is string => !!v))
  ).sort();
  const filteredResources = resources.filter((r) => {
    if (resProvider && r.provider !== resProvider) return false;
    if (resRegion && r.region?.text !== resRegion) return false;
    if (resExposure && r.exposure !== resExposure) return false;
    if (crownJewelsOnly && !r.crown_jewel) return false;
    return true;
  });
  const activeResource =
    filteredResources.find((r) => r.id === selectedResourceId) ?? filteredResources[0] ?? null;

  const hasCheckFilters = !!(checkEngine || checkStatus || checkSeverity || checkSearch);
  const hasResourceFilters = !!(resProvider || resRegion || resExposure || crownJewelsOnly);

  function reloadAll(): void {
    accountsLoad.reload();
    resourcesLoad.reload();
    checksLoad.reload();
  }

  function copySummary(): void {
    const markdown = buildCloudPostureSummaryMarkdown(accounts, resources, checks);
    void copyTextSafely(markdown).then((outcome) => {
      if (outcome === 'copied' || outcome === 'fallback') {
        action.announce('Copied summary as Markdown.');
      } else {
        action.announce(
          'Clipboard unavailable in this browser. Print this view for a paper export.'
        );
      }
    });
  }

  function clearCheckFilters(): void {
    setCheckEngine('');
    setCheckStatus('');
    setCheckSeverity('');
    setCheckSearch('');
    checkFilterRef.current?.focus();
  }

  function clearResourceFilters(): void {
    setResProvider('');
    setResRegion('');
    setResExposure('');
    setCrownJewelsOnly(false);
    resFilterRef.current?.focus();
  }

  function runPostureScan(provider?: CloudPostureProvider, cloudAccountId?: string): void {
    const lane: 'cloud' | 'k8s' | 'host_cis' | 'all' =
      provider === undefined
        ? 'all'
        : provider === 'kubernetes'
          ? 'k8s'
          : provider === 'ssh_host'
            ? 'host_cis'
            : 'cloud';
    action.run(async () => {
      const res = await api.call(
        PARITY_V2_CAPABILITIES.cloudScanRun,
        {
          lane,
          ...(cloudAccountId !== undefined ? { cloud_account_id: cloudAccountId } : {}),
        },
        launchedScanJobsSchema
      );
      reloadAll();
      const count = res.jobs.length;
      return provider
        ? `Queued ${count} read-only ${PROVIDER_META[provider].name} scan ${count === 1 ? 'job' : 'jobs'}.`
        : `Queued ${count} read-only cloud, K8s, and host posture scan ${count === 1 ? 'job' : 'jobs'}.`;
    });
  }

  function saveAccount(event: FormEvent): void {
    event.preventDefault();
    const key = acctKey.trim();
    const name = acctName.trim();
    if (!key || !name) {
      setAcctFormError('Enter both an account or target key and a display name.');
      return;
    }
    if (!IDENTIFIER_PATTERN.test(key)) {
      setAcctFormError(
        'Target key may only contain letters, digits, and . _ : / @ + # ~ = - with no spaces (max 300 characters).'
      );
      return;
    }
    if (name.length > 160) {
      setAcctFormError('Display name must be 160 characters or fewer.');
      return;
    }
    setAcctFormError(null);
    addAction.run(async () => {
      await api.call(
        PARITY_V2_CAPABILITIES.cloudAccountUpsert,
        {
          provider: acctProvider,
          account_key: key,
          display_name: name,
          environment: acctEnv,
          enabled: true,
        },
        z.object({ id: z.string() }).passthrough()
      );
      setAddOpen(false);
      setAcctKey('');
      setAcctName('');
      setAcctFormError(null);
      accountsLoad.reload();
      action.announce(`Saved read-only posture target ${name}.`);
    });
  }

  return (
    <div className="parity-page">
      <PrintBriefingHeader
        title="Cloud & Kubernetes posture"
        subtitle={`Read-only CSPM / CWPP / KSPM / Host CIS readiness: ${overallReadiness}`}
      />
      <ScreenHeader
        title="Cloud & K8s posture"
        chips={
          <>
            <li>Read-only CSPM / CWPP / KSPM / CIS</li>
            <li>Readiness: {overallReadiness}</li>
          </>
        }
      >
        <Button
          onClick={reloadAll}
          busy={accountsLoad.loading || resourcesLoad.loading || checksLoad.loading}
        >
          <ArrowClockwise size={16} aria-hidden="true" />
          Refresh
        </Button>
        <Button onClick={copySummary}>
          <Copy size={16} aria-hidden="true" />
          Copy summary (Markdown)
        </Button>
        {isAdmin ? (
          <>
            <Button
              onClick={() => {
                addAction.reset();
                setAcctFormError(null);
                setAddOpen(true);
              }}
            >
              <Plus size={16} aria-hidden="true" />
              Add target
            </Button>
            <Button
              variant="primary"
              busy={action.busy}
              busyLabel="Queueing..."
              onClick={() => runPostureScan()}
            >
              <Play size={16} aria-hidden="true" />
              Run posture scan
            </Button>
          </>
        ) : null}
      </ScreenHeader>

      <div className="v2-callout" data-tone="neutral">
        <span>
          Agentless cloud, Kubernetes, and authorized host posture checks use strictly read-only
          IAM, RBAC, and host credentials mounted on the scanner. Unexecuted checks always appear as{' '}
          <strong>Not run</strong>.
        </span>
      </div>

      {notWired ? (
        <div className="v2-callout" data-tone="warn" role="status">
          <span>
            Cloud posture capabilities are not enabled on this API instance yet. Status is{' '}
            <strong>Not run</strong> until the scanner and cloud posture backend are wired.
          </span>
          <StatusPill tone="neutral">Not run</StatusPill>
        </div>
      ) : null}

      {action.feedback}

      <KpiStrip
        label="Cloud and Kubernetes posture totals"
        items={[
          { term: 'Targets', value: accountsLoad.error && !notWired ? '-' : accounts.length },
          { term: 'Resources', value: resourcesLoad.error && !notWired ? '-' : resources.length },
          {
            term: 'Public exposed',
            value: resourcesLoad.error && !notWired ? '-' : publicResources,
            tone: publicResources > 0 ? 'stop' : 'neutral',
          },
          {
            term: 'Crown jewels',
            value: resourcesLoad.error && !notWired ? '-' : crownJewelResources,
            tone: crownJewelResources > 0 ? 'warn' : 'neutral',
          },
          {
            term: 'Failing checks',
            value: checksLoad.error && !notWired ? '-' : failingCount,
            tone: failingCount > 0 ? 'stop' : evaluatedChecks.length > 0 ? 'go' : 'neutral',
          },
          {
            term: 'Posture score',
            value: overallReadiness,
            tone: evaluatedChecks.length === 0 ? 'neutral' : failingCount > 0 ? 'warn' : 'go',
          },
        ]}
      />

      <section aria-label="Provider posture readiness">
        <div className="v2-card-grid">
          {providerSummaries.map((item) => {
            const meta = PROVIDER_META[item.provider];
            return (
              <article key={item.provider} className="v2-card">
                <div className="v2-card-head">
                  <h2 className="v2-card-title inline-flex items-center gap-1.5">
                    <CloudCheck size={16} aria-hidden="true" />
                    {meta.name}
                  </h2>
                  <StatusPill tone={postureTone(item.status)} dot>
                    {item.status === 'not_run' ? 'Not run' : label(item.status)}
                  </StatusPill>
                </div>
                <p className="v2-card-meta">
                  {item.scorePct !== null ? `${item.scorePct}% pass` : 'No checks run'} &middot;{' '}
                  {item.accounts} {item.accounts === 1 ? 'target' : 'targets'} &middot;{' '}
                  {item.failed} fail / {item.warned} warn
                </p>
                <p className="v2-card-body">{meta.scope}</p>
                <p className="font-mono text-xs text-muted [overflow-wrap:anywhere]">
                  {item.lastScannedAt
                    ? `Scanned ${formatTime(item.lastScannedAt)}`
                    : meta.credsHint}
                </p>
              </article>
            );
          })}
        </div>
      </section>

      <div className="parity-segments" role="group" aria-label="Cloud posture views">
        <button type="button" aria-pressed={view === 'checks'} onClick={() => setView('checks')}>
          Posture checks ({checks.length})
        </button>
        <button
          type="button"
          aria-pressed={view === 'resources'}
          onClick={() => setView('resources')}
        >
          Resource inventory ({resources.length})
        </button>
        <button
          type="button"
          aria-pressed={view === 'accounts'}
          onClick={() => setView('accounts')}
        >
          Configured targets ({accounts.length})
        </button>
        <button type="button" aria-pressed={view === 'edr'} onClick={() => setView('edr')}>
          Runtime EDR (eBPF)
        </button>
      </div>

      {view === 'checks' ? (
        <div className="parity-split">
          <section className="parity-panel" aria-label="Cloud and host posture checks">
            <div className="parity-filters">
              <div className="parity-field">
                <Field label="Engine" htmlFor={engineId}>
                  <select
                    ref={checkFilterRef}
                    id={engineId}
                    className={INPUT}
                    value={checkEngine}
                    onChange={(e) => setCheckEngine(e.target.value)}
                  >
                    <option value="">All engines</option>
                    {POSTURE_CHECK_ENGINES.map((eng) => (
                      <option key={eng} value={eng}>
                        {label(eng)}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <div className="parity-field">
                <Field label="Status" htmlFor={statusId}>
                  <select
                    id={statusId}
                    className={INPUT}
                    value={checkStatus}
                    onChange={(e) => setCheckStatus(e.target.value)}
                  >
                    <option value="">All statuses</option>
                    {POSTURE_CHECK_STATUSES.map((st) => (
                      <option key={st} value={st}>
                        {label(st)}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <div className="parity-field">
                <Field label="Severity" htmlFor={sevId}>
                  <select
                    id={sevId}
                    className={INPUT}
                    value={checkSeverity}
                    onChange={(e) => setCheckSeverity(e.target.value)}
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
              <div className="parity-field-wide">
                <Field label="Filter checks" htmlFor={checkSearchId}>
                  <input
                    id={checkSearchId}
                    type="search"
                    className={INPUT + ' ph-no-capture'}
                    placeholder="Check ID or title"
                    value={checkSearch}
                    onChange={(e) => setCheckSearch(e.target.value)}
                  />
                </Field>
              </div>
              {hasCheckFilters ? <Button onClick={clearCheckFilters}>Clear filters</Button> : null}
            </div>

            <TableFrame label="Cloud posture checks">
              <thead>
                <tr>
                  <th scope="col" className={TH}>
                    Check
                  </th>
                  <th scope="col" className={TH}>
                    Engine
                  </th>
                  <th scope="col" className={TH}>
                    Severity
                  </th>
                  <th scope="col" className={TH}>
                    Status
                  </th>
                  <th scope="col" className={TH}>
                    Checked
                  </th>
                </tr>
              </thead>
              <tbody className="ph-no-capture">
                <TableState
                  columns={5}
                  loading={checksLoad.loading && checksLoad.data === null}
                  error={
                    checksLoad.error && !notWired ? (
                      <div className="flex flex-wrap items-center gap-2">
                        <ErrorNotice
                          code={checksLoad.error}
                          surface="page"
                          capability={PARITY_V2_CAPABILITIES.cloudChecksList}
                          analytics={analytics}
                        />
                        <Button onClick={checksLoad.reload}>Retry</Button>
                      </div>
                    ) : null
                  }
                  empty={!checksLoad.loading && filteredChecks.length === 0}
                  emptyText={
                    checks.length === 0
                      ? 'No cloud, K8s, or host posture checks have executed yet. Add a read-only target and run a posture scan.'
                      : 'No posture checks match these filters. Clear the filters to inspect all recorded checks.'
                  }
                />
                {filteredChecks.map((check) => (
                  <tr
                    key={check.id}
                    className="parity-row-clickable"
                    tabIndex={0}
                    aria-selected={activeCheck?.id === check.id}
                    onClick={() => setSelectedCheckId(check.id)}
                    onKeyDown={(e) => onSelectableRowKeyDown(e, () => setSelectedCheckId(check.id))}
                  >
                    <DataCell label="Check" className={TD}>
                      <div className="font-medium text-ink [overflow-wrap:anywhere]">
                        <Text value={check.title} />
                      </div>
                      <div className="font-mono text-xs text-muted [overflow-wrap:anywhere]">
                        {check.check_id}
                      </div>
                    </DataCell>
                    <DataCell label="Engine" className={TD + ' font-mono text-xs'}>
                      {check.engine}
                    </DataCell>
                    <DataCell label="Severity" className={TD}>
                      <Mark value={check.severity} />
                    </DataCell>
                    <DataCell label="Status" className={TD}>
                      <StatusPill tone={postureTone(check.status)} dot>
                        {check.status === 'skipped' ? 'Not run' : label(check.status)}
                      </StatusPill>
                    </DataCell>
                    <DataCell label="Checked" className={TD + ' whitespace-nowrap text-xs'}>
                      {formatTime(check.checked_at)}
                    </DataCell>
                  </tr>
                ))}
              </tbody>
            </TableFrame>
          </section>

          <aside className="parity-panel" aria-label="Posture check details and remediation">
            <h2 className="inline-flex items-center gap-2">
              <ShieldCheck size={16} aria-hidden="true" />
              Check evidence &amp; remediation
            </h2>
            {!activeCheck ? (
              <p className="text-sm text-muted">
                Select a posture check row to inspect raw read-only evidence and defensive
                remediation steps.
              </p>
            ) : (
              <div className="flex flex-col gap-3 ph-no-capture">
                <div className="flex flex-wrap items-center gap-2">
                  <Mark value={activeCheck.severity} />
                  <StatusPill tone={postureTone(activeCheck.status)} dot>
                    {activeCheck.status === 'skipped' ? 'Not run' : label(activeCheck.status)}
                  </StatusPill>
                  <StatusPill>{activeCheck.engine}</StatusPill>
                </div>
                <h3 className="text-sm font-semibold text-ink">
                  <Text value={activeCheck.title} />
                </h3>
                <p className="font-mono text-xs text-muted">
                  {activeCheck.check_id} &middot; Checked {formatTime(activeCheck.checked_at)}
                </p>
                <div>
                  <p className="tag-type text-muted">Remediation guidance</p>
                  <p className="mt-1 text-sm text-ink">{defaultRemediation(activeCheck)}</p>
                </div>
                {activeCheck.finding_id ? (
                  <div>
                    <Link
                      to={'/findings/' + activeCheck.finding_id}
                      className="inline-flex items-center gap-1 text-sm text-accent hover:underline"
                    >
                      Open linked finding
                      <ArrowSquareOut size={14} aria-hidden="true" />
                    </Link>
                  </div>
                ) : null}
                {activeCheck.evidence ? (
                  <div>
                    <p className="tag-type mb-1 text-muted">Read-only evidence snapshot</p>
                    <pre className="parity-pre">{prettyJson(activeCheck.evidence.text)}</pre>
                  </div>
                ) : null}
              </div>
            )}
          </aside>
        </div>
      ) : null}

      {view === 'resources' ? (
        <div className="parity-split">
          <section className="parity-panel" aria-label="Cloud and host resource inventory">
            <div className="parity-filters">
              <div className="parity-field">
                <Field label="Provider" htmlFor={resProviderId}>
                  <select
                    ref={resFilterRef}
                    id={resProviderId}
                    className={INPUT}
                    value={resProvider}
                    onChange={(e) => setResProvider(e.target.value)}
                  >
                    <option value="">All providers</option>
                    {CLOUD_POSTURE_PROVIDERS.map((p) => (
                      <option key={p} value={p}>
                        {PROVIDER_META[p].name}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <div className="parity-field">
                <Field label="Region" htmlFor={resRegionId}>
                  <select
                    id={resRegionId}
                    className={INPUT}
                    value={resRegion}
                    onChange={(e) => setResRegion(e.target.value)}
                  >
                    <option value="">All regions</option>
                    {regions.map((reg) => (
                      <option key={reg} value={reg}>
                        {reg}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <div className="parity-field">
                <Field label="Exposure" htmlFor={resExposureId}>
                  <select
                    id={resExposureId}
                    className={INPUT}
                    value={resExposure}
                    onChange={(e) => setResExposure(e.target.value)}
                  >
                    <option value="">All exposure levels</option>
                    {CLOUD_EXPOSURES.map((exp) => (
                      <option key={exp} value={exp}>
                        {label(exp)}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <label className="inline-flex min-h-9 cursor-pointer items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={crownJewelsOnly}
                  onChange={(e) => setCrownJewelsOnly(e.target.checked)}
                />
                <span>Crown jewels only</span>
              </label>
              {hasResourceFilters ? (
                <Button onClick={clearResourceFilters}>Clear filters</Button>
              ) : null}
            </div>

            <TableFrame label="Cloud resource inventory">
              <thead>
                <tr>
                  <th scope="col" className={TH}>
                    Resource
                  </th>
                  <th scope="col" className={TH}>
                    Provider &amp; region
                  </th>
                  <th scope="col" className={TH}>
                    Exposure
                  </th>
                  <th scope="col" className={TH}>
                    Crown jewel
                  </th>
                  <th scope="col" className={TH}>
                    Last seen
                  </th>
                </tr>
              </thead>
              <tbody className="ph-no-capture">
                <TableState
                  columns={5}
                  loading={resourcesLoad.loading && resourcesLoad.data === null}
                  error={
                    resourcesLoad.error && !notWired ? (
                      <div className="flex flex-wrap items-center gap-2">
                        <ErrorNotice
                          code={resourcesLoad.error}
                          surface="page"
                          capability={PARITY_V2_CAPABILITIES.cloudResourcesList}
                          analytics={analytics}
                        />
                        <Button onClick={resourcesLoad.reload}>Retry</Button>
                      </div>
                    ) : null
                  }
                  empty={!resourcesLoad.loading && filteredResources.length === 0}
                  emptyText={
                    resources.length === 0
                      ? 'No cloud, cluster, or host resources inventoried yet.'
                      : 'No resources match these filters. Clear the filters to show all inventoried resources.'
                  }
                />
                {filteredResources.map((res) => (
                  <tr
                    key={res.id}
                    className="parity-row-clickable"
                    tabIndex={0}
                    aria-selected={activeResource?.id === res.id}
                    onClick={() => setSelectedResourceId(res.id)}
                    onKeyDown={(e) =>
                      onSelectableRowKeyDown(e, () => setSelectedResourceId(res.id))
                    }
                  >
                    <DataCell label="Resource" className={TD}>
                      <div className="font-mono text-xs font-medium text-ink [overflow-wrap:anywhere]">
                        <Text value={res.name} />
                      </div>
                      <div className="text-xs text-muted">{label(res.resource_kind)}</div>
                    </DataCell>
                    <DataCell label="Provider & region" className={TD + ' font-mono text-xs'}>
                      <div>{res.provider}</div>
                      <div className="text-muted">
                        {res.region ? <Text value={res.region} /> : 'global'}
                      </div>
                    </DataCell>
                    <DataCell label="Exposure" className={TD}>
                      <StatusPill tone={exposureTone(res.exposure)} dot>
                        {label(res.exposure)}
                      </StatusPill>
                    </DataCell>
                    <DataCell label="Crown jewel" className={TD}>
                      {res.crown_jewel ? (
                        <StatusPill tone="stop">Crown jewel</StatusPill>
                      ) : (
                        <span className="text-xs text-muted">Standard</span>
                      )}
                    </DataCell>
                    <DataCell label="Last seen" className={TD + ' whitespace-nowrap text-xs'}>
                      {formatTime(res.last_seen_at)}
                    </DataCell>
                  </tr>
                ))}
              </tbody>
            </TableFrame>
          </section>

          <aside className="parity-panel" aria-label="Selected cloud resource details">
            <h2>Resource attributes</h2>
            {!activeResource ? (
              <p className="text-sm text-muted">
                Select a resource row to inspect its identifier, exposure tags, and posture
                attributes.
              </p>
            ) : (
              <div className="flex flex-col gap-3 ph-no-capture">
                <div className="flex flex-wrap items-center gap-2">
                  <StatusPill tone={exposureTone(activeResource.exposure)} dot>
                    {label(activeResource.exposure)}
                  </StatusPill>
                  <StatusPill>{label(activeResource.resource_kind)}</StatusPill>
                  {activeResource.crown_jewel ? (
                    <StatusPill tone="stop">Crown jewel</StatusPill>
                  ) : null}
                </div>
                <h3 className="font-mono text-sm font-medium text-ink">
                  <Text value={activeResource.name} />
                </h3>
                <p className="font-mono text-xs text-muted [overflow-wrap:anywhere]">
                  <Text value={activeResource.resource_uid} />
                </p>
                {activeResource.posture_attrs ? (
                  <div>
                    <p className="tag-type mb-1 text-muted">Posture attributes</p>
                    <pre className="parity-pre">
                      {prettyJson(activeResource.posture_attrs.text)}
                    </pre>
                  </div>
                ) : null}
                {activeResource.tags ? (
                  <div>
                    <p className="tag-type mb-1 text-muted">Tags</p>
                    <pre className="parity-pre">{prettyJson(activeResource.tags.text)}</pre>
                  </div>
                ) : null}
              </div>
            )}
          </aside>
        </div>
      ) : null}

      {view === 'accounts' ? (
        <section className="parity-panel" aria-label="Configured cloud and host posture targets">
          <div className="parity-panel-head">
            <h2>Configured read-only targets</h2>
            {!isAdmin ? (
              <p className="text-xs text-muted">
                Administrators register cloud accounts, clusters, and authorized hosts.
              </p>
            ) : null}
          </div>
          <TableFrame label="Configured cloud targets">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Target
                </th>
                <th scope="col" className={TH}>
                  Provider
                </th>
                <th scope="col" className={TH}>
                  Environment
                </th>
                <th scope="col" className={TH}>
                  Last scan status
                </th>
                <th scope="col" className={TH}>
                  Last scanned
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
                loading={accountsLoad.loading && accountsLoad.data === null}
                error={
                  accountsLoad.error && !notWired ? (
                    <ErrorNotice
                      code={accountsLoad.error}
                      surface="page"
                      capability={PARITY_V2_CAPABILITIES.cloudAccountsList}
                      analytics={analytics}
                    />
                  ) : null
                }
                empty={!accountsLoad.loading && accounts.length === 0}
                emptyText="No cloud accounts, Kubernetes clusters, or authorized hosts are registered yet."
              />
              {accounts.map((acct) => (
                <tr key={acct.id}>
                  <DataCell label="Target" className={TD}>
                    <div className="font-medium text-ink">
                      <Text value={acct.display_name} />
                    </div>
                    <div className="font-mono text-xs text-muted">{acct.account_key}</div>
                  </DataCell>
                  <DataCell label="Provider" className={TD}>
                    {PROVIDER_META[acct.provider].name}
                  </DataCell>
                  <DataCell label="Environment" className={TD}>
                    {label(acct.environment)}
                  </DataCell>
                  <DataCell label="Status" className={TD}>
                    <StatusPill tone={postureTone(acct.last_status)} dot>
                      {acct.last_status === 'not_run' ? 'Not run' : label(acct.last_status)}
                    </StatusPill>
                  </DataCell>
                  <DataCell label="Last scanned" className={TD + ' whitespace-nowrap text-xs'}>
                    {acct.last_scanned_at ? formatTime(acct.last_scanned_at) : 'Never'}
                  </DataCell>
                  {isAdmin ? (
                    <DataCell label="Action" className={TD}>
                      <Button
                        busy={action.busy}
                        onClick={() => runPostureScan(acct.provider, acct.id)}
                        aria-label={`Scan ${acct.account_key}`}
                      >
                        <Play size={14} aria-hidden="true" />
                        Scan
                      </Button>
                    </DataCell>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </TableFrame>
        </section>
      ) : null}

      {view === 'edr' ? <EdrWorkspace /> : null}

      <Dialog
        open={addOpen}
        title="Add read-only posture target"
        onClose={() => {
          if (!addAction.busy) setAddOpen(false);
        }}
      >
        <form className="flex flex-col gap-3" onSubmit={saveAccount}>
          <p className="text-xs text-muted">
            Register a non-secret scope identifier. Read-only IAM, kubeconfig, or forced-command SSH
            credentials remain mounted as host files on the scanner container.
          </p>
          <Field label="Provider" htmlFor={acctProviderId}>
            <select
              id={acctProviderId}
              className={INPUT}
              value={acctProvider}
              onChange={(e) => setAcctProvider(e.target.value as CloudPostureProvider)}
            >
              {CLOUD_POSTURE_PROVIDERS.map((p) => (
                <option key={p} value={p}>
                  {PROVIDER_META[p].name}
                </option>
              ))}
            </select>
          </Field>
          <Field
            label="Account or target key"
            htmlFor={acctKeyId}
            hint="e.g. acme-prod-aws or prod-us-east-k8s (no spaces)"
          >
            <input
              id={acctKeyId}
              className={INPUT + ' ph-no-capture font-mono'}
              required
              maxLength={300}
              pattern="^[A-Za-z0-9._:\/@+#\~=\-]{1,300}$"
              value={acctKey}
              onChange={(e) => {
                setAcctKey(e.target.value);
                if (acctFormError) setAcctFormError(null);
              }}
            />
          </Field>
          <Field label="Display name" htmlFor={acctNameId} hint="e.g. Acme Cloud Production AWS">
            <input
              id={acctNameId}
              className={INPUT + ' ph-no-capture'}
              required
              maxLength={160}
              value={acctName}
              onChange={(e) => {
                setAcctName(e.target.value);
                if (acctFormError) setAcctFormError(null);
              }}
            />
          </Field>
          <Field label="Environment" htmlFor={acctEnvId}>
            <select
              id={acctEnvId}
              className={INPUT}
              value={acctEnv}
              onChange={(e) => setAcctEnv(e.target.value as (typeof CLOUD_ENVIRONMENTS)[number])}
            >
              {CLOUD_ENVIRONMENTS.map((env) => (
                <option key={env} value={env}>
                  {label(env)}
                </option>
              ))}
            </select>
          </Field>
          {acctFormError ? (
            <p className="text-xs text-danger" role="alert">
              {acctFormError}
            </p>
          ) : null}
          {addAction.feedback}
          <div className="flex justify-end gap-2 pt-2">
            <Button disabled={addAction.busy} onClick={() => setAddOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" busy={addAction.busy} busyLabel="Saving...">
              Save target
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  );
}

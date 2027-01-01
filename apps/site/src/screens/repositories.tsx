// Repositories & scans (repos.list/add/remove/pause/status/discovered, scans.list/launch/get).
// Manage watched git repositories, inspect per-branch sync coverage, review discovered GitHub
// repositories, and launch or inspect scanner jobs.
import {
  Archive,
  ArrowClockwise,
  DownloadSimple,
  Eye,
  GitPullRequest,
  Pause,
  Play,
  Plus,
  Trash,
  X,
} from '@phosphor-icons/react';
import { isRepoName } from '@panoptes/core';
import { type FormEvent, type ReactNode, useId, useState } from 'react';
import { z } from 'zod';
import { pageOf } from '../api.js';
import { label } from '../enums.js';
import { countsShown, duration, formatTime, prettyJson } from '../format.js';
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
import {
  KpiStrip,
  StatusPill,
  type Tone,
  downloadTextFile,
  kpi,
  loadAllRepos,
  onSelectableRowKeyDown,
} from './parity-ui.js';
import {
  PARITY_V2_CAPABILITIES,
  type SbomSnapshotSummary,
  type ScannerEngineRecentFailure,
  type ScannerEngineStatusItem,
  isCapabilityNotWired,
  launchedScanJobsSchema,
  sbomSnapshotDetailSchema,
  sbomSnapshotsListSchema,
  scannerEnginesStatusSchema,
} from './parity-v2-api.js';
import { RepoRetirementDialog, buildRetireAnnouncement } from './repositories-retirement.js';
import './parity.css';
import './parity-v2.css';

export interface ScannerEngineCatalogEntry {
  engine: string;
  label: string;
  version: string;
  license: string;
  category: 'external_binary' | 'native_analyzer';
  role: string;
  envFlag: string;
  cliFlag?: string;
  screenHref?: string;
  screenLabel?: string;
  optInNote?: string;
}

/** Canonical 14-engine Panoptes defensive scanner suite (9 external OSS binaries + 5 flagship native analyzers). */
export const SCANNER_ENGINE_CATALOG: readonly ScannerEngineCatalogEntry[] = [
  {
    engine: 'opengrep',
    label: 'OpenGrep',
    version: '2.2.0',
    license: 'LGPL-2.1',
    category: 'external_binary',
    role: 'SAST across 86 rules (12 rulepacks)',
    envFlag: 'PANOPTES_SCANNER_CODE_ENABLED',
  },
  {
    engine: 'gitleaks',
    label: 'Gitleaks',
    version: '8.30.1',
    license: 'MIT',
    category: 'external_binary',
    role: 'Repository and history secret detection',
    envFlag: 'PANOPTES_SCANNER_CODE_ENABLED',
  },
  {
    engine: 'kingfisher',
    label: 'Kingfisher',
    version: '2.23.0',
    license: 'Apache-2.0',
    category: 'external_binary',
    role: 'Offline secret detection (--no-validate default)',
    envFlag: 'PANOPTES_SCANNER_KINGFISHER_ENABLED',
  },
  {
    engine: 'trivy',
    label: 'Trivy',
    version: '0.77.0',
    license: 'Apache-2.0',
    category: 'external_binary',
    role: 'IaC config (Terraform/K8s/Docker) & lockfile CVEs',
    envFlag: 'PANOPTES_SCANNER_TRIVY_ENABLED',
  },
  {
    engine: 'syft',
    label: 'Syft',
    version: '1.58.0',
    license: 'Apache-2.0',
    category: 'external_binary',
    role: 'CycloneDX 1.7 and SPDX 2.3 SBOM generation',
    envFlag: 'PANOPTES_SCANNER_SYFT_ENABLED',
  },
  {
    engine: 'osv',
    label: 'OSV-Scanner',
    version: '2.8.0',
    license: 'Apache-2.0',
    category: 'external_binary',
    role: 'Lockfile and SBOM vulnerability matching',
    envFlag: 'PANOPTES_SCANNER_OSV_ENABLED',
  },
  {
    engine: 'zizmor',
    label: 'Zizmor',
    version: '1.33.1',
    license: 'MIT',
    category: 'external_binary',
    role: 'Offline GitHub Actions workflow security audit',
    envFlag: 'PANOPTES_SCANNER_ZIZMOR_ENABLED',
  },
  {
    engine: 'actionlint',
    label: 'Actionlint',
    version: '1.7.12',
    license: 'MIT',
    category: 'external_binary',
    role: 'GitHub Actions workflow syntax and shell checks',
    envFlag: 'PANOPTES_SCANNER_ACTIONLINT_ENABLED',
  },
  {
    engine: 'nuclei_passive',
    label: 'Nuclei (Passive opt-in)',
    version: '3.11.1',
    license: 'MIT',
    category: 'external_binary',
    role: 'Strictly passive TLS/DNS/headers checks (off by default)',
    envFlag: 'PANOPTES_SCANNER_NUCLEI_PASSIVE_ENABLED',
    optInNote: 'Requires explicit host allowlist; exploit/intrusive tags stripped.',
  },
  {
    engine: 'pqc',
    label: 'HNDL-PQC Analyzer',
    version: '1.0.0',
    license: 'MIT',
    category: 'native_analyzer',
    role: 'CBOM crypto inventory, Mosca X+Y>Z HNDL urgency ranking & TLS 1.3 X25519MLKEM768 probes',
    envFlag: 'PANOPTES_SCANNER_PQC_ENABLED',
    cliFlag: 'panoptes scan --engines hndl-pqc',
    screenHref: '/pqc',
    screenLabel: 'Open PQC readiness',
  },
  {
    engine: 'agent-guard',
    label: 'Agent Guard',
    version: '1.0.0',
    license: 'MIT',
    category: 'native_analyzer',
    role: 'Detects MCP server poisoning, IDE hook hijacks, prompt-injection surfaces & unsafe agent tool manifests',
    envFlag: 'PANOPTES_SCANNER_CODE_ENABLED',
    cliFlag: 'panoptes scan --engines agent-guard',
    screenHref: '/ai-posture',
    screenLabel: 'Open AI posture',
  },
  {
    engine: 'intent-drift',
    label: 'Intent Drift',
    version: '1.0.0',
    license: 'MIT',
    category: 'native_analyzer',
    role: 'Flags silent drift between declared security specs, policy contracts, and implemented code paths',
    envFlag: 'PANOPTES_SCANNER_CODE_ENABLED',
    cliFlag: 'panoptes scan --engines intent-drift',
    screenHref: '/findings',
    screenLabel: 'Open Findings',
  },
  {
    engine: 'auth-parity',
    label: 'Auth Parity',
    version: '1.0.0',
    license: 'MIT',
    category: 'native_analyzer',
    role: 'Audits route-level authentication, RBAC scope enforcement, and multi-tenant isolation parity',
    envFlag: 'PANOPTES_SCANNER_CODE_ENABLED',
    cliFlag: 'panoptes scan --engines auth-parity',
    screenHref: '/findings',
    screenLabel: 'Open Findings',
  },
  {
    engine: 'attack-delta',
    label: 'Attack Delta',
    version: '1.0.0',
    license: 'MIT',
    category: 'native_analyzer',
    role: 'Computes PR and commit attack-surface deltas, new entry points, and crown-jewel reachability regressions',
    envFlag: 'PANOPTES_SCANNER_CODE_ENABLED',
    cliFlag: 'panoptes scan --engines attack-delta',
    screenHref: '/attack-paths',
    screenLabel: 'Open Attack paths',
  },
];

/** Backward-compatible alias for the expanded 14-engine scanner catalog (9 external binaries + 5 native analyzers). */
export const TEN_SCANNER_ENGINES: readonly ScannerEngineCatalogEntry[] = SCANNER_ENGINE_CATALOG;

export type EngineHealthStatus = 'ok' | 'partial' | 'failing' | 'not_run';

export type MergedScannerEngine = ScannerEngineCatalogEntry & {
  enabled: boolean;
  status: EngineHealthStatus;
  lastRunAt: string | null;
  lastSuccessAt: string | null;
  lastFailureAt: string | null;
  lastFailureReason: string | null;
  partialCoverage: boolean;
  lastJobState: string | null;
  recentFailures: readonly ScannerEngineRecentFailure[];
};

type EngineStatusInput = Pick<ScannerEngineStatusItem, 'engine' | 'enabled' | 'last_run_at'> &
  Partial<
    Omit<ScannerEngineStatusItem, 'engine' | 'enabled' | 'last_run_at' | 'status'> & {
      status: EngineHealthStatus | 'pass' | 'warn' | 'fail';
    }
  >;

function normalizeEngineStatus(
  raw: EngineHealthStatus | 'pass' | 'warn' | 'fail' | undefined
): EngineHealthStatus {
  if (raw === 'ok' || raw === 'pass') return 'ok';
  if (raw === 'partial' || raw === 'warn') return 'partial';
  if (raw === 'failing' || raw === 'fail') return 'failing';
  return 'not_run';
}

/** Merges server-reported scanner statuses with the canonical 14-engine catalog, never showing disabled or degraded engines as ok. */
export function mergeScannerEngines(
  reported: readonly EngineStatusInput[] | null | undefined
): MergedScannerEngine[] {
  const byKey = new Map((reported ?? []).map((item) => [item.engine, item]));
  return SCANNER_ENGINE_CATALOG.map((spec) => {
    const live = byKey.get(spec.engine);
    const enabled = live?.enabled ?? false;
    const rawStatus = normalizeEngineStatus(live?.status);
    const status: EngineHealthStatus = !enabled ? 'not_run' : rawStatus;
    return {
      ...spec,
      version: live?.version ?? spec.version,
      license: live?.license ?? spec.license,
      enabled,
      status,
      lastRunAt: live?.last_run_at ?? null,
      lastSuccessAt: live?.last_success_at ?? null,
      lastFailureAt: live?.last_failure_at ?? null,
      lastFailureReason: live?.last_failure_reason ?? null,
      partialCoverage:
        status === 'partial' || status === 'failing' || Boolean(live?.partial_coverage && enabled),
      lastJobState: live?.last_job_state ?? null,
      recentFailures: live?.recent_failures ?? [],
    };
  });
}

export function engineTone(status: EngineHealthStatus): Tone {
  if (status === 'ok') return 'go';
  if (status === 'partial') return 'warn';
  if (status === 'failing') return 'stop';
  return 'neutral';
}

export function engineStatusLabel(status: EngineHealthStatus): string {
  if (status === 'ok') return 'OK';
  if (status === 'partial') return 'Partial';
  if (status === 'failing') return 'Failing';
  return 'Not run';
}

function engineStateBadge(eng: MergedScannerEngine): { tone: Tone; text: string } {
  if (eng.status === 'failing') return { tone: 'stop', text: 'Degraded' };
  if (eng.status === 'partial') return { tone: 'warn', text: 'Partial coverage' };
  if (eng.status === 'ok') return { tone: 'go', text: 'Active' };
  return { tone: 'neutral', text: eng.enabled ? 'Enabled' : 'Disabled' };
}

function formatFailureTarget(failure: ScannerEngineRecentFailure): string {
  if (failure.repo_name && failure.branch) return `${failure.repo_name}@${failure.branch}`;
  if (failure.repo_name) return failure.repo_name;
  if (failure.branch) return failure.branch;
  return 'scan target';
}

export function ScannerEngineCard({ eng }: { eng: MergedScannerEngine }): ReactNode {
  const stateBadge = engineStateBadge(eng);
  const showFailureContext =
    (eng.status === 'failing' || eng.status === 'partial') &&
    (eng.lastFailureReason !== null || eng.recentFailures.length > 0);
  return (
    <article className="v2-card">
      <div className="v2-card-head">
        <h3 className="v2-card-title">
          {eng.label}{' '}
          <span className="font-mono text-xs font-normal text-muted">v{eng.version}</span>
        </h3>
        <StatusPill tone={engineTone(eng.status)} dot>
          {engineStatusLabel(eng.status)}
        </StatusPill>
      </div>
      <p className="v2-card-body">{eng.role}</p>
      <div className="flex flex-wrap items-center gap-2">
        <StatusPill tone={eng.category === 'native_analyzer' ? 'signal' : 'neutral'}>
          {eng.category === 'native_analyzer' ? 'Native analyzer' : 'External binary'}
        </StatusPill>
        <StatusPill tone={stateBadge.tone}>{stateBadge.text}</StatusPill>
        <StatusPill>{eng.license}</StatusPill>
      </div>
      {showFailureContext ? (
        <div
          className="v2-callout ph-no-capture"
          data-tone={eng.status === 'failing' ? 'stop' : 'warn'}
          role="status"
        >
          <div className="flex flex-col gap-1 min-w-0">
            {eng.lastFailureReason ? (
              <div className="font-mono text-xs text-ink [overflow-wrap:anywhere]">
                {eng.status === 'failing' ? 'Failure reason: ' : 'Coverage notice: '}
                {eng.lastFailureReason}
              </div>
            ) : null}
            {eng.recentFailures.slice(0, 3).map((failure, idx) => (
              <div
                key={`${failure.repo_name ?? 'target'}:${failure.branch ?? ''}:${failure.finished_at}:${idx}`}
                className="font-mono text-xs text-muted [overflow-wrap:anywhere]"
              >
                {formatFailureTarget(failure)} &middot; {failure.reason} (
                {formatTime(failure.finished_at)})
              </div>
            ))}
          </div>
        </div>
      ) : null}
      <p className="font-mono text-xs text-muted">{eng.cliFlag ?? eng.envFlag}</p>
      {eng.optInNote ? <p className="text-xs text-muted">{eng.optInNote}</p> : null}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-col gap-0.5">
          <p className="font-mono text-xs text-muted">
            {eng.lastRunAt ? `Last run ${formatTime(eng.lastRunAt)}` : 'No completed run yet'}
          </p>
          {eng.lastSuccessAt && eng.status !== 'ok' ? (
            <p className="font-mono text-xs text-muted">
              Last good run {formatTime(eng.lastSuccessAt)}
            </p>
          ) : eng.status === 'failing' || eng.status === 'partial' ? (
            <p className="font-mono text-xs text-muted">Last good run: none recorded</p>
          ) : null}
          {eng.lastFailureAt && eng.status === 'failing' ? (
            <p className="font-mono text-xs text-muted">
              Last failure {formatTime(eng.lastFailureAt)}
            </p>
          ) : null}
        </div>
        {eng.screenHref && eng.screenLabel ? (
          <Link to={eng.screenHref} className="text-xs font-medium text-accent">
            {eng.screenLabel}
          </Link>
        ) : null}
      </div>
    </article>
  );
}

function sbomFormatLabel(format: SbomSnapshotSummary['format']): string {
  if (format === 'cyclonedx_1_7') return 'CycloneDX 1.7';
  if (format === 'spdx_2_3') return 'SPDX 2.3';
  return 'CBOM CycloneDX 1.7';
}

export const LAUNCH_KINDS = [
  'all',
  'inventory',
  'code',
  'intel',
  'dependabot',
  'supply',
  'images',
  'addresses',
  'pulls',
  'history',
  'ciem',
  'dspm',
  'surface',
  'hosts',
  'hosted_drift',
  'probe',
  'crawl',
  'liveness',
  'discovery',
  'activity',
  'catalog',
] as const;

export const DESK_WIDE_SCAN_KINDS: ReadonlySet<string> = new Set([
  'surface',
  'hosts',
  'hosted_drift',
  'crawl',
  'discovery',
  'activity',
  'catalog',
  'addresses',
  'liveness',
]);

export function isDeskWideScanKind(kind: string): boolean {
  return DESK_WIDE_SCAN_KINDS.has(kind);
}

const HTTPS_REPO_URL = /^https:\/\/[A-Za-z0-9.-]+(\/[A-Za-z0-9._~/-]*)?$/;
const BRANCH_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$/;

function isValidRepoBranch(branch: string): boolean {
  return (
    BRANCH_NAME_PATTERN.test(branch) &&
    !branch.includes('..') &&
    !branch.includes('//') &&
    !branch.endsWith('/') &&
    !branch.endsWith('.') &&
    !branch.endsWith('.lock')
  );
}

function isValidRepoUrl(raw: string): boolean {
  if (!HTTPS_REPO_URL.test(raw) || raw.length > 2000) return false;
  try {
    const parsed = new URL(raw);
    const host = parsed.hostname.toLowerCase();
    return (
      parsed.protocol === 'https:' &&
      parsed.port === '' &&
      parsed.username === '' &&
      parsed.password === '' &&
      host.includes('.') &&
      !host.endsWith('.local') &&
      !host.endsWith('.internal') &&
      !host.endsWith('.invalid') &&
      !host.endsWith('.localhost') &&
      !/^\d+(?:\.\d+){3}$/.test(host)
    );
  } catch {
    return false;
  }
}

export const lastGoodEngineRunSchema = z.object({
  finished_at: z.string(),
  job_id: z.string().nullable().optional().default(null),
  commit: z.string().nullable().optional().default(null),
});
export type LastGoodEngineRunView = z.output<typeof lastGoodEngineRunSchema>;

export const branchEngineHealthSchema = z.object({
  last_scan_at: z.string().nullable(),
  coverage_status: z.enum(['complete', 'degraded', 'failed', 'not_run']).optional(),
  partial_coverage: z.boolean(),
  failed_engines: z.array(z.string()),
  partial_engines: z.array(z.string()),
  engine_failure_reasons: z.record(z.string(), z.string()).optional().default({}),
  last_good_engine_runs: z.record(z.string(), lastGoodEngineRunSchema).optional().default({}),
});
export type BranchEngineHealthView = z.output<typeof branchEngineHealthSchema>;

export const repoBranchCoverageSchema = branchEngineHealthSchema.extend({
  branch: z.string(),
});
export type RepoBranchCoverageView = z.output<typeof repoBranchCoverageSchema>;

export const repoSchema = z.object({
  id: z.guid(),
  name: z.string(),
  url: z.string(),
  branches: z.array(z.string()),
  enabled: z.boolean(),
  sync_state: outside,
  scan_state: outside,
  branch_coverage: z.array(repoBranchCoverageSchema).optional(),
  created_at: z.string(),
  updated_at: z.string(),
});

const repoStatusSchema = z.object({
  items: z.array(
    z.object({
      name: z.string(),
      enabled: z.boolean(),
      branches: z.array(
        z.object({
          branch: z.string(),
          coverage_status: z.enum(['complete', 'degraded', 'failed', 'not_run']).optional(),
          last_good_engine_runs: z.record(z.string(), lastGoodEngineRunSchema).optional(),
          sync: z.record(z.string(), z.unknown()).nullable().optional(),
          coverage: z.record(z.string(), z.unknown()).nullable().optional(),
          engine_health: branchEngineHealthSchema.optional(),
        })
      ),
    })
  ),
});

const discoveredSchema = z.object({
  owners: z.array(
    z.object({
      owner: outside,
      checked_at: z.string(),
      outcome: z.string(),
      not_run_class: z.string().nullable(),
      seen: z.int().nullable(),
    })
  ),
  items: z.array(
    z.object({
      full_name: outside,
      owner: outside,
      name: outside,
      visibility: z.string().nullable(),
      archived: z.boolean(),
      default_branch: outside.nullable(),
      pushed_at: z.string().nullable(),
      url: outside.nullable(),
      seen_at: z.string(),
      gone: z.boolean(),
      watched_as: z.string().nullable(),
      suggested_name: z.string().nullable(),
    })
  ),
});

const scanEngineRunSchema = z.object({
  engine: z.string(),
  outcome: z.enum(['ok', 'partial', 'failed', 'not_run']),
  findings_count: z.int().min(0),
  partial_coverage: z.boolean(),
  failure_reason: z.string().nullable(),
  started_at: z.string(),
  finished_at: z.string(),
});

export const scanJobSchema = z.object({
  id: z.guid(),
  kind: z.string(),
  state: z.string(),
  coverage_status: z.enum(['complete', 'degraded', 'failed', 'not_run']).optional(),
  repo: z.string().nullable(),
  branch: z.string().nullable(),
  domain: z.string().nullable(),
  attempts: z.int(),
  created_at: z.string(),
  started_at: z.string().nullable(),
  finished_at: z.string().nullable(),
  counts: z.record(z.string(), z.unknown()),
  partial_coverage: z.boolean().optional().default(false),
  failed_engines: z.array(z.string()).optional().default([]),
  engine_failure_reasons: z.record(z.string(), z.string()).optional().default({}),
  last_good_engine_runs: z.record(z.string(), lastGoodEngineRunSchema).optional().default({}),
  error: outside.nullable(),
});
export type ScanJobView = z.output<typeof scanJobSchema>;

export function isScanJobDegraded(
  job: Pick<ScanJobView, 'state' | 'coverage_status' | 'partial_coverage' | 'failed_engines'>
): boolean {
  if (job.coverage_status === 'degraded') return true;
  return job.state === 'done' && (job.partial_coverage || job.failed_engines.length > 0);
}

export function ScanJobStatusBadge({
  job,
}: {
  job: Pick<ScanJobView, 'state' | 'coverage_status' | 'partial_coverage' | 'failed_engines'>;
}): ReactNode {
  if (isScanJobDegraded(job)) {
    return (
      <StatusPill tone={job.failed_engines.length > 0 ? 'stop' : 'warn'} dot>
        Degraded coverage
      </StatusPill>
    );
  }
  if (job.state === 'done' && job.coverage_status === 'not_run') {
    return (
      <StatusPill tone="neutral" dot>
        Not run
      </StatusPill>
    );
  }
  return <Mark value={job.state} />;
}

export function formatLastGoodEngineRun(run: LastGoodEngineRunView | undefined): string {
  if (!run) return 'Last good run: none';
  const sha = run.commit ? ` (${run.commit.slice(0, 7)})` : '';
  return `Last good run ${formatTime(run.finished_at)}${sha}`;
}

export function ScanDegradedEngineList({
  failedEngines,
  partialEngines = [],
  failureReasons,
  lastGoodEngineRuns,
  prefix,
}: {
  failedEngines: readonly string[];
  partialEngines?: readonly string[];
  failureReasons: Readonly<Record<string, string>>;
  lastGoodEngineRuns: Readonly<Record<string, LastGoodEngineRunView>>;
  prefix?: string;
}): ReactNode {
  const affected = [...new Set([...failedEngines, ...partialEngines])].sort();
  if (affected.length === 0) return null;
  return (
    <div className="flex flex-col gap-0.5 font-mono text-xs text-muted [overflow-wrap:anywhere]">
      {affected.map((engine) => {
        const reason = failureReasons[engine];
        const lastGood = lastGoodEngineRuns[engine];
        return (
          <span key={engine}>
            {prefix ? `${prefix}: ` : ''}
            {engine}
            {reason ? ` (${reason})` : ''} &middot; {formatLastGoodEngineRun(lastGood)}
          </span>
        );
      })}
    </div>
  );
}

const scanDetailSchema = scanJobSchema.extend({
  result: outside.nullable(),
  engine_runs: z.array(scanEngineRunSchema).optional().default([]),
});

const launchResultSchema = z.object({
  repos: z.int(),
  jobs: z.array(
    z.object({ id: z.guid(), kind: z.string(), state: z.string(), deduplicated: z.boolean() })
  ),
});

type View = 'repos' | 'scans' | 'engines' | 'sbom' | 'discovered';

export function RepositoriesScreen(): ReactNode {
  const { api, account, analytics } = useApp();
  const isAdmin = account.role === 'admin';
  const [view, setView] = useState<View>('repos');
  const [drawerSbomId, setDrawerSbomId] = useState<string | null>(null);
  const [sbomFormatFilter, setSbomFormatFilter] = useState('');
  const sbomFormatFilterId = useId();

  // Add repo form state
  const [addOpen, setAddOpen] = useState(false);
  const [repoName, setRepoName] = useState('');
  const [repoUrl, setRepoUrl] = useState('');
  const [repoBranches, setRepoBranches] = useState('main');
  const [removeTarget, setRemoveTarget] = useState<string | null>(null);
  const [retireDialog, setRetireDialog] = useState<{ open: boolean; repo: string }>({
    open: false,
    repo: '',
  });

  // Launch scan form state
  const [launchRepo, setLaunchRepo] = useState('');
  const [launchKind, setLaunchKind] = useState<(typeof LAUNCH_KINDS)[number]>('all');
  const [scanStateFilter, setScanStateFilter] = useState('');
  const [scanCursors, setScanCursors] = useState<string[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [addError, setAddError] = useState<string | null>(null);

  const nameId = useId();
  const urlId = useId();
  const branchesId = useId();
  const launchRepoId = useId();
  const launchKindId = useId();
  const scanStateId = useId();

  const action = useAction();
  const addAction = useAction();
  const removeAction = useAction();

  const repos = useLoad(async () => {
    const items = await loadAllRepos(api, repoSchema);
    const names = items.map((r) => r.name);
    const statusItems: z.output<typeof repoStatusSchema>['items'] = [];
    for (let i = 0; i < names.length; i += 100) {
      const chunk = names.slice(i, i + 100);
      const res = await api
        .call('repos.status', { names: chunk }, repoStatusSchema)
        .catch(() => null);
      if (res) statusItems.push(...res.items);
    }
    return { items, status: statusItems.length > 0 ? { items: statusItems } : null };
  }, account.id);

  const scanCursor = scanCursors.at(-1);
  const scanQuery = {
    ...(scanStateFilter ? { state: scanStateFilter } : {}),
    ...(scanCursor ? { cursor: scanCursor } : {}),
    limit: 25,
  };
  const scans = useLoad(
    () => api.call('scans.list', scanQuery, pageOf(scanJobSchema)),
    JSON.stringify(scanQuery),
    { enabled: view === 'scans' }
  );

  const scanDetail = useLoad(
    () =>
      selectedScanId
        ? api.call('scans.get', { id: selectedScanId }, scanDetailSchema)
        : Promise.resolve(null),
    selectedScanId ?? '',
    { enabled: view === 'scans' && selectedScanId !== null }
  );

  const discovered = useLoad(() => api.call('repos.discovered', {}, discoveredSchema), account.id);
  const enginesLoad = useLoad(
    () => api.call(PARITY_V2_CAPABILITIES.scannerEnginesStatus, {}, scannerEnginesStatusSchema),
    account.id
  );
  const sbomsLoad = useLoad(
    () =>
      api.call(
        PARITY_V2_CAPABILITIES.sbomSnapshotsList,
        { limit: 100, ...(sbomFormatFilter ? { format: sbomFormatFilter } : {}) },
        sbomSnapshotsListSchema
      ),
    `${account.id}:${sbomFormatFilter}`,
    { enabled: view === 'sbom' }
  );
  const sbomDetailLoad = useLoad(
    () =>
      drawerSbomId
        ? api.call(
            PARITY_V2_CAPABILITIES.sbomSnapshotGet,
            { id: drawerSbomId },
            sbomSnapshotDetailSchema
          )
        : Promise.resolve(null),
    drawerSbomId ?? '',
    { enabled: drawerSbomId !== null }
  );

  const mergedEngines = mergeScannerEngines(enginesLoad.data?.engines);
  const enabledEnginesCount = mergedEngines.filter((e) => e.enabled).length;
  const failingEnginesCount = mergedEngines.filter((e) => e.status === 'failing').length;
  const partialEnginesCount = mergedEngines.filter((e) => e.status === 'partial').length;
  const healthyEnginesCount = mergedEngines.filter((e) => e.status === 'ok').length;
  const enginesHeadlineTone: Tone =
    failingEnginesCount > 0
      ? 'stop'
      : partialEnginesCount > 0
        ? 'warn'
        : healthyEnginesCount > 0
          ? 'go'
          : 'neutral';
  const sboms = sbomsLoad.data?.items ?? [];
  const sbomsNotWired = isCapabilityNotWired(sbomsLoad.error);
  const enginesNotWired = isCapabilityNotWired(enginesLoad.error);
  const enginesUnread = enginesLoad.data === null && !enginesNotWired;

  const repoList = repos.data?.items ?? [];
  const activeRepos = repoList.filter((r) => r.enabled);
  const statusMap = new Map(repos.data?.status?.items.map((s) => [s.name, s]) ?? []);
  const activeCount = activeRepos.length;
  const pausedCount = repoList.length - activeCount;
  const deskWideLaunch = isDeskWideScanKind(launchKind);
  const effectiveLaunchRepo =
    !deskWideLaunch && activeRepos.some((r) => r.name === launchRepo) ? launchRepo : '';

  function openAddDialog(): void {
    addAction.reset();
    setAddError(null);
    setAddOpen(true);
  }

  function closeAddDialog(): void {
    if (addAction.busy) return;
    addAction.reset();
    setAddError(null);
    setAddOpen(false);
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

  function addRepo(event: FormEvent): void {
    event.preventDefault();
    const name = repoName.trim();
    const url = repoUrl.trim();
    const branches = repoBranches
      .split(',')
      .map((b) => b.trim())
      .filter(Boolean);
    if (!name || !url) return;
    if (!isRepoName(name)) {
      setAddError('Use a repository name such as demo/shop without spaces.');
      return;
    }
    if (!isValidRepoUrl(url)) {
      setAddError(
        'Clone URL must be a valid public HTTPS URL without credentials (for example https://github.com/acme/app.git).'
      );
      return;
    }
    if (branches.length > 20 || branches.some((b) => !isValidRepoBranch(b))) {
      setAddError('Use valid comma-separated branch names such as main, staging.');
      return;
    }
    setAddError(null);
    addAction.run(async () => {
      await api.call(
        'repos.add',
        { name, url, ...(branches.length > 0 ? { branches } : {}) },
        repoSchema.extend({ created: z.boolean() })
      );
      setAddOpen(false);
      setRepoName('');
      setRepoUrl('');
      setRepoBranches('main');
      setAddError(null);
      repos.reload();
      action.announce(`Watching ${name}.`);
    });
  }

  function togglePause(name: string, currentlyEnabled: boolean): void {
    action.run(async () => {
      await api.call('repos.pause', { name, paused: currentlyEnabled }, repoSchema);
      repos.reload();
      return currentlyEnabled ? `Paused ${name}.` : `Resumed ${name}.`;
    });
  }

  function confirmRemove(name: string): void {
    removeAction.run(async () => {
      await api.call(
        'repos.remove',
        { name },
        z.object({ name: z.string(), inventory_items: z.int() })
      );
      setRemoveTarget(null);
      repos.reload();
      action.announce(`Removed ${name}.`);
    });
  }

  function launchScan(event: FormEvent): void {
    event.preventDefault();
    action.run(async () => {
      const res = await api.call(
        'scans.launch',
        {
          kind: launchKind,
          ...(!deskWideLaunch && effectiveLaunchRepo ? { repo: effectiveLaunchRepo } : {}),
        },
        launchResultSchema
      );
      scans.reload();
      return `Queued ${res.jobs.length} scan ${res.jobs.length === 1 ? 'job' : 'jobs'}.`;
    });
  }

  return (
    <div className="parity-page">
      <ScreenHeader title="Repositories & scans">
        <Button
          onClick={() => {
            repos.reload();
            enginesLoad.reload();
            if (view === 'scans') scans.reload();
            if (view === 'sbom') sbomsLoad.reload();
            if (view === 'discovered') discovered.reload();
          }}
          busy={repos.loading}
        >
          <ArrowClockwise size={16} aria-hidden="true" />
          Refresh
        </Button>
        {isAdmin ? (
          <Button variant="primary" onClick={openAddDialog}>
            <Plus size={16} aria-hidden="true" />
            Add repository
          </Button>
        ) : null}
      </ScreenHeader>

      {action.feedback}

      <KpiStrip
        label="Repository summary"
        items={[
          { term: 'Watched', ...kpi(repos.data !== null, repoList.length) },
          {
            term: 'Active',
            ...kpi(repos.data !== null, activeCount, activeCount > 0 ? 'go' : 'neutral'),
          },
          {
            term: 'Paused',
            ...kpi(repos.data !== null, pausedCount, pausedCount > 0 ? 'warn' : 'neutral'),
          },
          {
            term: 'Scanner engines',
            ...(enginesNotWired
              ? { value: `0 / ${TEN_SCANNER_ENGINES.length}`, tone: 'neutral' as const }
              : kpi(
                  enginesLoad.data !== null,
                  `${enabledEnginesCount} / ${TEN_SCANNER_ENGINES.length}`,
                  enginesHeadlineTone
                )),
          },
          { term: 'Discovered', value: discovered.data?.items.length ?? '-' },
        ]}
      />

      {enginesLoad.error && !enginesNotWired ? (
        <ErrorNotice
          code={enginesLoad.error}
          surface="page"
          capability={PARITY_V2_CAPABILITIES.scannerEnginesStatus}
          analytics={analytics}
          internalMessage="Scanner engine status could not be loaded. Select Refresh to try again."
        />
      ) : null}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="parity-segments" role="group" aria-label="Repositories views">
          <button type="button" aria-pressed={view === 'repos'} onClick={() => setView('repos')}>
            Watched repositories
          </button>
          <button type="button" aria-pressed={view === 'scans'} onClick={() => setView('scans')}>
            Scans queue
          </button>
          <button
            type="button"
            aria-pressed={view === 'engines'}
            onClick={() => setView('engines')}
          >
            Scanner engines ({SCANNER_ENGINE_CATALOG.length})
          </button>
          <button type="button" aria-pressed={view === 'sbom'} onClick={() => setView('sbom')}>
            SBOM &amp; CBOM
          </button>
          <button
            type="button"
            aria-pressed={view === 'discovered'}
            onClick={() => setView('discovered')}
          >
            Discovered on GitHub
          </button>
        </div>
      </div>

      {view === 'repos' ? (
        <section className="parity-panel" aria-label="Watched repositories">
          {isAdmin ? (
            <div className="parity-panel-head">
              <div>
                <h2>Watched repositories</h2>
                <p className="text-xs text-muted">
                  Removing a watch stops scanning and clears cached inventory only. Retiring
                  findings is a separate two-step action that also works for already-unwatched
                  repositories.
                </p>
              </div>
              <Button onClick={() => setRetireDialog({ open: true, repo: '' })}>
                <Archive size={15} aria-hidden="true" />
                Retire unwatched repository
              </Button>
            </div>
          ) : null}
          <TableFrame label="Watched repositories">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Repository
                </th>
                <th scope="col" className={TH}>
                  Branches
                </th>
                <th scope="col" className={TH}>
                  State
                </th>
                <th scope="col" className={TH}>
                  Updated
                </th>
                <th scope="col" className={TH}>
                  Actions
                </th>
              </tr>
            </thead>
            <tbody className="ph-no-capture">
              <TableState
                columns={5}
                loading={repos.loading && repos.data === null}
                error={
                  repos.error ? (
                    <ErrorNotice
                      code={repos.error}
                      surface="page"
                      capability="repos.list"
                      analytics={analytics}
                    />
                  ) : null
                }
                empty={!repos.loading && repoList.length === 0}
                emptyText="No repositories are watched yet. Add a repository to enable scanner engines."
              />
              {repoList.map((repo) => {
                const st = statusMap.get(repo.name);
                return (
                  <tr key={repo.id}>
                    <DataCell label="Repository" className={TD}>
                      <div className="font-mono text-xs font-medium text-ink">{repo.name}</div>
                      <div className="text-xs text-muted">{repo.url}</div>
                    </DataCell>
                    <DataCell label="Branches" className={TD + ' font-mono text-xs'}>
                      {repo.branches.join(', ')}
                      {st && st.branches.length > 0 ? (
                        <div className="mt-1 text-muted">
                          {st.branches.length} {st.branches.length === 1 ? 'branch' : 'branches'}{' '}
                          tracked
                        </div>
                      ) : null}
                    </DataCell>
                    <DataCell label="State" className={TD}>
                      {(() => {
                        const branchSummaries: RepoBranchCoverageView[] =
                          st && st.branches.length > 0
                            ? st.branches.map((b) => ({
                                branch: b.branch,
                                last_scan_at: b.engine_health?.last_scan_at ?? null,
                                coverage_status:
                                  b.coverage_status ??
                                  b.engine_health?.coverage_status ??
                                  (b.engine_health?.partial_coverage ||
                                  (b.engine_health?.failed_engines.length ?? 0) > 0
                                    ? 'degraded'
                                    : b.engine_health?.last_scan_at
                                      ? 'complete'
                                      : 'not_run'),
                                partial_coverage: b.engine_health?.partial_coverage ?? false,
                                failed_engines: b.engine_health?.failed_engines ?? [],
                                partial_engines: b.engine_health?.partial_engines ?? [],
                                engine_failure_reasons:
                                  b.engine_health?.engine_failure_reasons ?? {},
                                last_good_engine_runs:
                                  b.last_good_engine_runs ??
                                  b.engine_health?.last_good_engine_runs ??
                                  {},
                              }))
                            : (repo.branch_coverage ?? []);
                        const degradedBranches = branchSummaries.filter(
                          (b) =>
                            b.coverage_status === 'degraded' ||
                            b.partial_coverage ||
                            b.failed_engines.length > 0 ||
                            b.partial_engines.length > 0
                        );
                        const hasFailed = degradedBranches.some((b) => b.failed_engines.length > 0);
                        const allComplete =
                          branchSummaries.length > 0 &&
                          degradedBranches.length === 0 &&
                          branchSummaries.every((b) => b.coverage_status === 'complete');
                        return (
                          <div className="flex flex-col items-start gap-1">
                            <StatusPill tone={repo.enabled ? 'go' : 'neutral'} dot>
                              {repo.enabled ? 'Active' : 'Paused'}
                            </StatusPill>
                            {degradedBranches.length > 0 ? (
                              <>
                                <StatusPill tone={hasFailed ? 'stop' : 'warn'} dot>
                                  Degraded coverage
                                </StatusPill>
                                {degradedBranches.map((b) => (
                                  <ScanDegradedEngineList
                                    key={b.branch}
                                    prefix={b.branch}
                                    failedEngines={b.failed_engines}
                                    partialEngines={b.partial_engines}
                                    failureReasons={b.engine_failure_reasons}
                                    lastGoodEngineRuns={b.last_good_engine_runs}
                                  />
                                ))}
                              </>
                            ) : allComplete ? (
                              <StatusPill tone="go" dot>
                                Complete coverage
                              </StatusPill>
                            ) : null}
                          </div>
                        );
                      })()}
                    </DataCell>
                    <DataCell label="Updated" className={TD + ' whitespace-nowrap text-xs'}>
                      {formatTime(repo.updated_at)}
                    </DataCell>
                    <DataCell label="Actions" className={TD}>
                      <div className="flex flex-wrap gap-1.5">
                        <Link
                          to="/deep-audit"
                          state={{ view: 'ci-policies', repo: repo.name }}
                          title={'Configure CI gate for ' + repo.name}
                          className="press inline-flex min-h-8 items-center justify-center gap-1.5 whitespace-nowrap rounded-[var(--radius-control)] border border-line-strong bg-surface px-3 py-1 text-sm font-medium text-ink transition-colors hover:bg-sunken max-sm:min-h-11"
                        >
                          <GitPullRequest size={14} aria-hidden="true" />
                          CI gate
                          <span className="sr-only"> for {repo.name}</span>
                        </Link>
                        {isAdmin ? (
                          <>
                            <Button
                              busy={action.busy}
                              onClick={() => togglePause(repo.name, repo.enabled)}
                            >
                              {repo.enabled ? (
                                <>
                                  <Pause size={14} aria-hidden="true" />
                                  Pause
                                </>
                              ) : (
                                <>
                                  <Play size={14} aria-hidden="true" />
                                  Resume
                                </>
                              )}
                            </Button>
                            <Button
                              onClick={() => setRetireDialog({ open: true, repo: repo.name })}
                              aria-label={'Retire findings for ' + repo.name}
                            >
                              <Archive size={14} aria-hidden="true" />
                              Retire findings
                            </Button>
                            <Button
                              variant="danger"
                              onClick={() => openRemoveDialog(repo.name)}
                              aria-label={'Remove ' + repo.name}
                            >
                              <Trash size={14} aria-hidden="true" />
                              Remove
                            </Button>
                          </>
                        ) : null}
                      </div>
                    </DataCell>
                  </tr>
                );
              })}
            </tbody>
          </TableFrame>
        </section>
      ) : null}

      {view === 'scans' ? (
        <div className="flex flex-col gap-4">
          {isAdmin ? (
            <section className="parity-panel" aria-label="Launch a scan">
              <h2>Launch scan job</h2>
              <form className="parity-filters" onSubmit={launchScan}>
                <div className="parity-field">
                  <Field label="Scan kind" htmlFor={launchKindId}>
                    <select
                      id={launchKindId}
                      className={INPUT}
                      value={launchKind}
                      onChange={(e) => {
                        const next = e.target.value as (typeof LAUNCH_KINDS)[number];
                        setLaunchKind(next);
                        if (isDeskWideScanKind(next)) setLaunchRepo('');
                      }}
                    >
                      {LAUNCH_KINDS.map((k) => (
                        <option key={k} value={k}>
                          {label(k)}
                        </option>
                      ))}
                    </select>
                  </Field>
                </div>
                <div className="parity-field-wide">
                  <Field
                    label="Repository (optional)"
                    htmlFor={launchRepoId}
                    {...(deskWideLaunch
                      ? { hint: 'Desk-wide scan kinds run across the whole installation.' }
                      : {})}
                  >
                    <select
                      id={launchRepoId}
                      className={INPUT}
                      disabled={deskWideLaunch}
                      value={effectiveLaunchRepo}
                      onChange={(e) => setLaunchRepo(e.target.value)}
                    >
                      <option value="">
                        {deskWideLaunch
                          ? 'Desk-wide (not repo-scoped)'
                          : 'All enabled repositories'}
                      </option>
                      {activeRepos.map((r) => (
                        <option key={r.id} value={r.name}>
                          {r.name}
                        </option>
                      ))}
                    </select>
                  </Field>
                </div>
                <Button type="submit" variant="primary" busy={action.busy} busyLabel="Queueing...">
                  <Play size={16} aria-hidden="true" />
                  Launch scan
                </Button>
              </form>
            </section>
          ) : null}

          <div className="parity-split">
            <section className="parity-panel" aria-label="Scanner jobs">
              <div className="parity-panel-head">
                <h2>Recent scan jobs</h2>
                <div className="parity-field" style={{ maxWidth: 180 }}>
                  <Field label="State" htmlFor={scanStateId}>
                    <select
                      id={scanStateId}
                      className={INPUT}
                      value={scanStateFilter}
                      onChange={(e) => {
                        setScanStateFilter(e.target.value);
                        setScanCursors([]);
                      }}
                    >
                      <option value="">All states</option>
                      {['queued', 'claimed', 'done', 'failed'].map((s) => (
                        <option key={s} value={s}>
                          {label(s)}
                        </option>
                      ))}
                    </select>
                  </Field>
                </div>
              </div>

              <TableFrame label="Scan jobs">
                <thead>
                  <tr>
                    <th scope="col" className={TH}>
                      Job
                    </th>
                    <th scope="col" className={TH}>
                      Target
                    </th>
                    <th scope="col" className={TH}>
                      State
                    </th>
                    <th scope="col" className={TH}>
                      Created
                    </th>
                  </tr>
                </thead>
                <tbody className="ph-no-capture">
                  <TableState
                    columns={4}
                    loading={scans.loading && scans.data === null}
                    error={
                      scans.error ? (
                        <ErrorNotice
                          code={scans.error}
                          surface="page"
                          capability="scans.list"
                          analytics={analytics}
                        />
                      ) : null
                    }
                    empty={!scans.loading && (scans.data?.items.length ?? 0) === 0}
                    emptyText="No scan jobs recorded yet."
                  />
                  {(scans.data?.items ?? []).map((job) => (
                    <tr
                      key={job.id}
                      className="parity-row-clickable"
                      tabIndex={0}
                      aria-selected={selectedScanId === job.id}
                      onClick={() => setSelectedScanId(job.id)}
                      onKeyDown={(e) => onSelectableRowKeyDown(e, () => setSelectedScanId(job.id))}
                    >
                      <DataCell label="Job" className={TD + ' font-mono text-xs'}>
                        {job.kind}
                      </DataCell>
                      <DataCell label="Target" className={TD + ' font-mono text-xs text-muted'}>
                        {job.repo ?? job.domain ?? 'All'}
                        {job.branch ? '@' + job.branch : ''}
                      </DataCell>
                      <DataCell label="State" className={TD}>
                        {isScanJobDegraded(job) ? (
                          <div className="flex flex-col items-start gap-1">
                            <ScanJobStatusBadge job={job} />
                            <ScanDegradedEngineList
                              failedEngines={job.failed_engines}
                              partialEngines={Object.keys(job.engine_failure_reasons)}
                              failureReasons={job.engine_failure_reasons}
                              lastGoodEngineRuns={job.last_good_engine_runs}
                            />
                          </div>
                        ) : (
                          <ScanJobStatusBadge job={job} />
                        )}
                      </DataCell>
                      <DataCell label="Created" className={TD + ' whitespace-nowrap text-xs'}>
                        {formatTime(job.created_at)}
                      </DataCell>
                    </tr>
                  ))}
                </tbody>
              </TableFrame>
              <Pager
                canPrevious={scanCursors.length > 0}
                canNext={scans.data?.next_cursor !== null && scans.data?.next_cursor !== undefined}
                busy={scans.loading}
                onPrevious={() => setScanCursors((prev) => prev.slice(0, -1))}
                onNext={() => {
                  const next = scans.data?.next_cursor;
                  if (next) setScanCursors((prev) => [...prev, next]);
                }}
              />
            </section>

            <aside className="parity-panel" aria-label="Scan job details">
              <h2>Scan details</h2>
              {selectedScanId === null ? (
                <p className="text-sm text-muted">
                  Select a scan job to inspect its timing, counts, error or output summary.
                </p>
              ) : scanDetail.loading && !scanDetail.data ? (
                <p className="text-sm text-muted" role="status">
                  Loading job...
                </p>
              ) : scanDetail.error ? (
                <ErrorNotice
                  code={scanDetail.error}
                  surface="page"
                  capability="scans.get"
                  analytics={analytics}
                />
              ) : scanDetail.data ? (
                <div className="flex flex-col gap-3 text-sm ph-no-capture">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs">{scanDetail.data.kind}</span>
                    <ScanJobStatusBadge job={scanDetail.data} />
                    {scanDetail.data.started_at && scanDetail.data.finished_at ? (
                      <span className="font-mono text-xs text-muted">
                        {duration(scanDetail.data.started_at, scanDetail.data.finished_at)}
                      </span>
                    ) : null}
                  </div>
                  {isScanJobDegraded(scanDetail.data) ? (
                    <div
                      className="v2-callout"
                      data-tone={scanDetail.data.failed_engines.length > 0 ? 'stop' : 'warn'}
                      role="status"
                    >
                      <div className="flex flex-col gap-1 min-w-0">
                        <span>
                          Degraded coverage
                          {scanDetail.data.failed_engines.length > 0
                            ? `: failed engines: ${scanDetail.data.failed_engines.join(', ')}`
                            : ': one or more engines completed with partial coverage.'}
                        </span>
                        <ScanDegradedEngineList
                          failedEngines={scanDetail.data.failed_engines}
                          partialEngines={Object.keys(scanDetail.data.engine_failure_reasons)}
                          failureReasons={scanDetail.data.engine_failure_reasons}
                          lastGoodEngineRuns={scanDetail.data.last_good_engine_runs}
                        />
                      </div>
                    </div>
                  ) : null}
                  {scanDetail.data.engine_runs.length > 0 ? (
                    <div className="flex flex-col gap-1.5">
                      <p className="tag-type text-muted">Engine outcomes</p>
                      <div className="flex flex-col gap-1">
                        {scanDetail.data.engine_runs.map((run) => {
                          const mappedStatus: EngineHealthStatus =
                            run.outcome === 'failed' ? 'failing' : run.outcome;
                          const lastGood = scanDetail.data?.last_good_engine_runs[run.engine];
                          return (
                            <div
                              key={`${run.engine}:${run.finished_at}`}
                              className="flex flex-wrap items-center justify-between gap-2 text-xs"
                            >
                              <div className="flex items-center gap-2">
                                <span className="font-mono text-ink">{run.engine}</span>
                                <StatusPill tone={engineTone(mappedStatus)} dot>
                                  {engineStatusLabel(mappedStatus)}
                                </StatusPill>
                              </div>
                              <div className="flex flex-col items-end font-mono text-muted [overflow-wrap:anywhere]">
                                <span>
                                  {run.failure_reason
                                    ? run.failure_reason
                                    : run.outcome === 'not_run'
                                      ? 'disabled'
                                      : `${run.findings_count} ${run.findings_count === 1 ? 'finding' : 'findings'}`}
                                </span>
                                {run.outcome === 'failed' || run.outcome === 'partial' ? (
                                  <span>{formatLastGoodEngineRun(lastGood)}</span>
                                ) : null}
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  ) : null}
                  <div className="flex flex-wrap gap-2">
                    {countsShown(
                      Object.fromEntries(
                        Object.entries(scanDetail.data.counts).filter(
                          (entry): entry is [string, number] => typeof entry[1] === 'number'
                        )
                      )
                    ).map(([k, v]) => (
                      <StatusPill key={k}>
                        {k}: {v}
                      </StatusPill>
                    ))}
                  </div>
                  {scanDetail.data.error ? (
                    <p role="alert" className="text-danger">
                      <Text value={scanDetail.data.error} />
                    </p>
                  ) : null}
                  {scanDetail.data.result ? (
                    <pre className="parity-pre">{prettyJson(scanDetail.data.result.text)}</pre>
                  ) : null}
                </div>
              ) : null}
            </aside>
          </div>
        </div>
      ) : null}

      {view === 'engines' ? (
        <section
          className="parity-panel"
          aria-label="Scanner pipeline: 9 external binaries and 5 flagship native analyzers"
        >
          <div className="parity-panel-head">
            <div>
              <h2>Scanner pipeline (9 external binaries + 5 flagship native analyzers)</h2>
              <p className="text-xs text-muted">
                All engines are strictly read-only and disabled by default until opted in on the
                scanner container or invoked via{' '}
                <code>
                  panoptes scan --engines agent-guard,intent-drift,auth-parity,attack-delta,hndl-pqc
                </code>
                . Unexecuted engines always display Not run.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {failingEnginesCount > 0 ? (
                <StatusPill tone="stop" dot>
                  {failingEnginesCount} failing
                </StatusPill>
              ) : null}
              {partialEnginesCount > 0 ? (
                <StatusPill tone="warn" dot>
                  {partialEnginesCount} partial
                </StatusPill>
              ) : null}
              {enginesUnread ? (
                <StatusPill>{enginesLoad.loading ? 'Loading' : 'Not loaded'}</StatusPill>
              ) : (
                <StatusPill tone={enginesNotWired ? 'neutral' : enginesHeadlineTone} dot>
                  {enabledEnginesCount} of {SCANNER_ENGINE_CATALOG.length} enabled
                </StatusPill>
              )}
            </div>
          </div>
          {failingEnginesCount > 0 || partialEnginesCount > 0 ? (
            <div
              className="v2-callout"
              data-tone={failingEnginesCount > 0 ? 'stop' : 'warn'}
              role="status"
            >
              <span>
                {failingEnginesCount > 0
                  ? `${failingEnginesCount} scanner ${failingEnginesCount === 1 ? 'engine is' : 'engines are'} failing`
                  : `${partialEnginesCount} scanner ${partialEnginesCount === 1 ? 'engine reported' : 'engines reported'} partial coverage`}
                {failingEnginesCount > 0 && partialEnginesCount > 0
                  ? ` and ${partialEnginesCount} reported partial coverage`
                  : ''}
                . Completed scan jobs with failed engines are marked Degraded coverage until every
                enabled engine succeeds cleanly.
              </span>
            </div>
          ) : null}
          {enginesNotWired ? (
            <div className="v2-callout" data-tone="warn" role="status">
              <span>
                Engine telemetry capability is not wired on this API instance yet. All 9 external
                binaries and 5 flagship native analyzers are listed below with honest{' '}
                <strong>Not run</strong> status.
              </span>
            </div>
          ) : null}
          {enginesUnread ? null : (
            <div className="v2-card-grid">
              {mergedEngines.map((eng) => (
                <ScannerEngineCard key={eng.engine} eng={eng} />
              ))}
            </div>
          )}
        </section>
      ) : null}

      {view === 'sbom' ? (
        <section className="parity-panel" aria-label="CycloneDX and SPDX SBOM snapshots">
          <div className="parity-panel-head">
            <div>
              <h2>CycloneDX / SPDX SBOM &amp; CBOM snapshots</h2>
              <p className="text-xs text-muted">
                Inspect component counts, SHA-256 digests, and download CycloneDX 1.7, SPDX 2.3, or
                CBOM snapshots generated by Syft and Panoptes PQC.
              </p>
            </div>
            <div className="flex flex-wrap items-end gap-2">
              <div className="parity-field" style={{ maxWidth: 200 }}>
                <Field label="Format" htmlFor={sbomFormatFilterId}>
                  <select
                    id={sbomFormatFilterId}
                    className={INPUT}
                    value={sbomFormatFilter}
                    onChange={(e) => setSbomFormatFilter(e.target.value)}
                  >
                    <option value="">All formats</option>
                    <option value="cyclonedx_1_7">CycloneDX 1.7</option>
                    <option value="spdx_2_3">SPDX 2.3</option>
                    <option value="cbom_cyclonedx_1_7">CBOM CycloneDX 1.7</option>
                  </select>
                </Field>
              </div>
              {isAdmin ? (
                <Button
                  variant="primary"
                  busy={action.busy}
                  onClick={() =>
                    action.run(async () => {
                      const res = await api.call(
                        PARITY_V2_CAPABILITIES.sbomGenerateRun,
                        {},
                        launchedScanJobsSchema
                      );
                      sbomsLoad.reload();
                      const count = res.jobs.length;
                      return `Queued ${count} Syft SBOM generation ${count === 1 ? 'job' : 'jobs'}.`;
                    })
                  }
                >
                  <Play size={15} aria-hidden="true" />
                  Generate SBOM
                </Button>
              ) : null}
            </div>
          </div>

          {sbomsNotWired ? (
            <div className="v2-callout" data-tone="warn" role="status">
              <span>
                SBOM snapshot capabilities are not enabled on this API instance yet. Enable Syft to
                list and download snapshots.
              </span>
              <StatusPill tone="neutral">Not run</StatusPill>
            </div>
          ) : null}

          <TableFrame label="SBOM and CBOM snapshots">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Target &amp; format
                </th>
                <th scope="col" className={TH}>
                  Generator
                </th>
                <th scope="col" className={TH}>
                  Components
                </th>
                <th scope="col" className={TH}>
                  SHA-256 digest
                </th>
                <th scope="col" className={TH}>
                  Created
                </th>
                <th scope="col" className={TH}>
                  Action
                </th>
              </tr>
            </thead>
            <tbody className="ph-no-capture">
              <TableState
                columns={6}
                loading={sbomsLoad.loading && sbomsLoad.data === null}
                error={
                  sbomsLoad.error && !sbomsNotWired ? (
                    <ErrorNotice
                      code={sbomsLoad.error}
                      surface="page"
                      capability={PARITY_V2_CAPABILITIES.sbomSnapshotsList}
                      analytics={analytics}
                    />
                  ) : null
                }
                empty={!sbomsLoad.loading && sboms.length === 0}
                emptyText="No CycloneDX, SPDX, or CBOM snapshots stored yet. Enable PANOPTES_SCANNER_SYFT_ENABLED and generate a snapshot."
              />
              {sboms.map((snap) => (
                <tr key={snap.id}>
                  <DataCell label="Target" className={TD}>
                    <div className="font-mono text-xs font-medium text-ink">
                      {snap.image_ref ? (
                        <Text value={snap.image_ref} />
                      ) : (
                        `${snap.repo ?? 'workspace'}${snap.branch ? '@' + snap.branch : ''}`
                      )}
                    </div>
                    <div className="mt-1">
                      <StatusPill>{sbomFormatLabel(snap.format)}</StatusPill>
                    </div>
                  </DataCell>
                  <DataCell label="Generator" className={TD + ' font-mono text-xs'}>
                    {snap.generator} v{snap.generator_version}
                  </DataCell>
                  <DataCell label="Components" className={TD + ' font-mono text-xs'}>
                    {snap.component_count}
                  </DataCell>
                  <DataCell label="Digest" className={TD + ' font-mono text-xs text-muted'}>
                    {snap.digest_sha256.slice(0, 16)}...
                  </DataCell>
                  <DataCell label="Created" className={TD + ' whitespace-nowrap text-xs'}>
                    {formatTime(snap.created_at)}
                  </DataCell>
                  <DataCell label="Action" className={TD}>
                    <Button onClick={() => setDrawerSbomId(snap.id)}>
                      <Eye size={14} aria-hidden="true" />
                      Inspect &amp; download
                    </Button>
                  </DataCell>
                </tr>
              ))}
            </tbody>
          </TableFrame>
        </section>
      ) : null}

      {view === 'discovered' ? (
        <section className="parity-panel" aria-label="Discovered GitHub repositories">
          <h2>Discovered repositories</h2>
          <TableFrame label="Discovered repositories">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Repository
                </th>
                <th scope="col" className={TH}>
                  Visibility
                </th>
                <th scope="col" className={TH}>
                  Status
                </th>
                <th scope="col" className={TH}>
                  Last seen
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
                columns={isAdmin ? 5 : 4}
                loading={discovered.loading && discovered.data === null}
                error={
                  discovered.error ? (
                    <ErrorNotice
                      code={discovered.error}
                      surface="page"
                      capability="repos.discovered"
                      analytics={analytics}
                    />
                  ) : null
                }
                empty={!discovered.loading && (discovered.data?.items.length ?? 0) === 0}
                emptyText="No GitHub repositories have been discovered yet. Enable the discovery engine in the scanner to list organization repositories."
              />
              {(discovered.data?.items ?? []).map((item) => (
                <tr key={item.full_name.text}>
                  <DataCell label="Repository" className={TD + ' font-mono text-xs'}>
                    <Text value={item.full_name} />
                  </DataCell>
                  <DataCell label="Visibility" className={TD}>
                    {item.visibility ? label(item.visibility) : 'Unknown'}
                    {item.archived ? <> &middot; Archived</> : null}
                  </DataCell>
                  <DataCell label="Status" className={TD}>
                    {item.watched_as ? (
                      <StatusPill tone="go" dot>
                        Watched
                      </StatusPill>
                    ) : item.gone ? (
                      <StatusPill>Gone</StatusPill>
                    ) : (
                      <StatusPill tone="warn">Unwatched</StatusPill>
                    )}
                  </DataCell>
                  <DataCell label="Last seen" className={TD + ' whitespace-nowrap text-xs'}>
                    {formatTime(item.seen_at)}
                  </DataCell>
                  {isAdmin ? (
                    <DataCell label="Action" className={TD}>
                      {!item.watched_as && !item.gone && item.url && item.suggested_name ? (
                        <Button
                          busy={action.busy}
                          onClick={() =>
                            action.run(async () => {
                              await api.call(
                                'repos.add',
                                {
                                  name: item.suggested_name ?? item.full_name.text,
                                  url: item.url?.text ?? '',
                                  branches: [item.default_branch?.text ?? 'main'],
                                },
                                repoSchema.extend({ created: z.boolean() })
                              );
                              repos.reload();
                              discovered.reload();
                              return 'Added repository to watch list.';
                            })
                          }
                        >
                          <Plus size={14} aria-hidden="true" />
                          Watch
                        </Button>
                      ) : null}
                    </DataCell>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </TableFrame>
        </section>
      ) : null}

      <Dialog
        open={drawerSbomId !== null}
        side="right"
        title="SBOM snapshot viewer"
        dismissOnBackdrop
        onClose={() => setDrawerSbomId(null)}
      >
        <div className="sheet-bar">
          <p className="tag-type">SBOM / CBOM viewer</p>
          <button
            type="button"
            className="mast-button"
            aria-label="Close SBOM drawer"
            onClick={() => setDrawerSbomId(null)}
          >
            <X size={18} aria-hidden="true" />
          </button>
        </div>
        <div className="drawer-body ph-no-capture">
          {sbomDetailLoad.loading && !sbomDetailLoad.data ? (
            <p role="status" className="text-sm text-muted">
              Loading SBOM document...
            </p>
          ) : sbomDetailLoad.error ? (
            <ErrorNotice
              code={sbomDetailLoad.error}
              surface="page"
              capability={PARITY_V2_CAPABILITIES.sbomSnapshotGet}
              analytics={analytics}
            />
          ) : sbomDetailLoad.data ? (
            <>
              <div className="flex flex-wrap items-center gap-2">
                <StatusPill tone="go" dot>
                  {sbomFormatLabel(sbomDetailLoad.data.format)}
                </StatusPill>
                <StatusPill>{sbomDetailLoad.data.component_count} components</StatusPill>
              </div>
              <p className="font-mono text-xs text-muted [overflow-wrap:anywhere]">
                SHA-256: {sbomDetailLoad.data.digest_sha256}
              </p>
              <Button
                variant="primary"
                onClick={() => {
                  const detail = sbomDetailLoad.data;
                  if (!detail) return;
                  downloadTextFile(
                    `panoptes-${detail.format}-${detail.id.slice(0, 8)}.json`,
                    prettyJson(detail.document.text)
                  );
                  action.announce(`Downloaded ${sbomFormatLabel(detail.format)} JSON file.`);
                }}
              >
                <DownloadSimple size={16} aria-hidden="true" />
                Download {sbomFormatLabel(sbomDetailLoad.data.format)} JSON
              </Button>
              {sbomDetailLoad.data.license_summary ? (
                <div>
                  <p className="tag-type mb-1 text-muted">License summary</p>
                  <pre className="parity-pre">
                    {prettyJson(sbomDetailLoad.data.license_summary.text)}
                  </pre>
                </div>
              ) : null}
              <div>
                <p className="tag-type mb-1 text-muted">Document preview</p>
                <pre className="parity-pre">
                  {prettyJson(sbomDetailLoad.data.document.text).slice(0, 20_000)}
                </pre>
              </div>
            </>
          ) : null}
        </div>
      </Dialog>

      <Dialog open={addOpen} title="Add watched repository" onClose={closeAddDialog}>
        <form className="flex flex-col gap-3" onSubmit={addRepo}>
          <Field label="Repository name" htmlFor={nameId} hint="Short slug, e.g. owner/repo">
            <input
              id={nameId}
              className={INPUT + ' ph-no-capture'}
              required
              placeholder="acme/app"
              value={repoName}
              onChange={(e) => setRepoName(e.target.value)}
            />
          </Field>
          <Field label="Clone URL" htmlFor={urlId} hint="HTTPS URL without credentials">
            <input
              id={urlId}
              className={INPUT + ' ph-no-capture'}
              required
              placeholder="https://github.com/acme/app.git"
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
            />
          </Field>
          <Field label="Branches" htmlFor={branchesId} hint="Comma-separated branch names">
            <input
              id={branchesId}
              className={INPUT + ' ph-no-capture'}
              value={repoBranches}
              onChange={(e) => setRepoBranches(e.target.value)}
            />
          </Field>
          {addError ? (
            <p role="alert" className="text-sm text-danger">
              {addError}
            </p>
          ) : null}
          {addAction.feedback}
          <div className="flex justify-end gap-2 pt-2">
            <Button disabled={addAction.busy} onClick={closeAddDialog}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" busy={addAction.busy} busyLabel="Adding...">
              Add repository
            </Button>
          </div>
        </form>
      </Dialog>

      <Dialog
        open={removeTarget !== null}
        title="Remove watched repository"
        onClose={closeRemoveDialog}
      >
        <p className="text-sm text-muted">
          Stop watching <code className="ph-no-capture text-ink">{removeTarget}</code>? Removing the
          watch deletes cached inventory only while existing findings remain open on record. Use{' '}
          <strong>Retire findings</strong> separately if this repository is decommissioned.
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
              if (removeTarget) confirmRemove(removeTarget);
            }}
          >
            Remove repository
          </Button>
        </div>
      </Dialog>

      <RepoRetirementDialog
        open={retireDialog.open}
        initialRepo={retireDialog.repo}
        onClose={() => setRetireDialog({ open: false, repo: '' })}
        onRetired={(result) => {
          setRetireDialog({ open: false, repo: '' });
          repos.reload();
          action.announce(buildRetireAnnouncement(result));
        }}
      />
    </div>
  );
}

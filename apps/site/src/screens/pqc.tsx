// Post-Quantum Cryptography (PQC) Readiness screen (/pqc):
// CNSA 2.0 / NIST FIPS 203-205 Crypto-Agility Readiness dashboard featuring CBOM inventory
// (quantum-safe vs hybrid-ready vs vulnerable-2030 vs deprecated-now), live TLS 1.3
// X25519MLKEM768 endpoint probes, and prioritized migration roadmap.
import { ArrowClockwise, Copy, DownloadSimple, Key, LockKey, Play } from '@phosphor-icons/react';
import { type ReactNode, useId, useRef, useState } from 'react';
import { label } from '../enums.js';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import {
  Button,
  DataCell,
  ErrorNotice,
  Field,
  INPUT,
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
import { KpiStrip, StatusPill, type Tone, copyTextSafely, downloadTextFile } from './parity-ui.js';
import {
  HNDL_URGENCY_TIERS,
  type HndlUrgencyTier,
  PARITY_V2_CAPABILITIES,
  PQC_ASSET_TYPES,
  PQC_PRIMITIVES,
  PQC_STATUSES,
  type PqcAssetItem,
  type PqcTlsProbeItem,
  isCapabilityNotWired,
  launchedScanJobsSchema,
  pqcInventoryListSchema,
  pqcTlsProbesListSchema,
  sbomSnapshotsListSchema,
} from './parity-v2-api.js';
import { safeJsonParse } from './parity-ui.js';
import './parity.css';
import './parity-v2.css';

export const CNSA2_MILESTONES = [
  {
    date: '2027-01-01',
    title: 'NSS acquisition & CBOM gate',
    detail:
      'Inventory asymmetric cryptography (CBOM) and prefer ML-KEM (FIPS 203) / ML-DSA (FIPS 204).',
  },
  {
    date: '2030-12-31',
    title: 'Classical deprecation target',
    detail: 'Phase out standalone RSA < 3072, classical ECDSA, and non-hybrid TLS key exchange.',
  },
  {
    date: '2031-12-31',
    title: 'CNSA 2.0 full enforcement',
    detail: 'Enforce ML-KEM-1024, ML-DSA-87, SLH-DSA (FIPS 205), AES-256, and SHA-384/512.',
  },
  {
    date: '2035-01-01',
    title: 'NIST IR 8547 transition',
    detail: 'Complete enterprise retirement of quantum-vulnerable public-key protocols.',
  },
] as const;

export function pqcStatusTone(status: string): Tone {
  if (status === 'quantum_safe' || status === 'hybrid_ready' || status === 'compliant') return 'go';
  if (status === 'vulnerable_2030' || status === 'classical_only') return 'warn';
  if (status === 'deprecated_now' || status === 'legacy_insecure' || status === 'error') {
    return 'stop';
  }
  return 'neutral';
}

export function pqcStatusLabel(status: string): string {
  switch (status) {
    case 'quantum_safe':
      return 'Quantum safe';
    case 'hybrid_ready':
      return 'Hybrid ready';
    case 'vulnerable_2030':
      return 'Vulnerable (2030)';
    case 'deprecated_now':
      return 'Deprecated now';
    case 'compliant':
      return 'CNSA 2.0 compliant';
    case 'classical_only':
      return 'Classical only';
    case 'legacy_insecure':
      return 'Legacy insecure';
    default:
      return label(status);
  }
}

export interface AssetHndlAssessment {
  urgency: HndlUrgencyTier;
  shelfLifeYears: number;
  migrationLeadYears: number;
  marginYears: number;
}

export function hndlUrgencyTone(tier: HndlUrgencyTier): Tone {
  if (tier === 'immediate_hndl') return 'stop';
  if (tier === 'urgent_migration') return 'warn';
  if (tier === 'quantum_safe') return 'go';
  return 'neutral';
}

export function hndlUrgencyLabel(tier: HndlUrgencyTier): string {
  switch (tier) {
    case 'immediate_hndl':
      return 'Immediate HNDL';
    case 'urgent_migration':
      return 'Urgent migration';
    case 'plan_transition':
      return 'Plan transition';
    case 'ephemeral_low_risk':
      return 'Ephemeral / low risk';
    case 'quantum_safe':
      return 'Quantum safe';
  }
}

/**
 * Resolves Mosca's Theorem (X + Y > Z, default Z = 7y) HNDL urgency from server-annotated
 * fields or deterministic path/primitive heuristics matching `apps/scanner/src/pqc/hndl.ts`.
 */
export function classifyAssetHndl(asset: PqcAssetItem): AssetHndlAssessment {
  const threatHorizon = 7;
  const pathLower = asset.source_path.text.toLowerCase();
  const isEphemeral = /\b(test|spec|mock|stub|fake|fixture|example|dev|tmp|cache)\b/.test(
    pathLower
  );
  // Never infer regulated HIPAA/PCI/GDPR data from weak filename keywords alone; only
  // treat concrete backup/vault/archive key stores as 7y long-lived secret storage.
  const isBackupOrVault = /\b(vault|backup|archive|kms)\b/.test(pathLower);
  const isAuthOrRoot = /\b(auth|jwt|oauth|oidc|cert|ca|root|tls|ssl|key|secret|sign)\b/.test(
    pathLower
  );
  const isTlsMinFloor = asset.rule_id === 'pqc:tls_1_2_min_floor';

  const shelfLifeYears =
    asset.hndl_shelf_life_years ??
    (isEphemeral
      ? 0.5
      : isBackupOrVault
        ? 7
        : isAuthOrRoot || asset.asset_type === 'certificate' || asset.asset_type === 'key'
          ? 7
          : asset.asset_type === 'protocol'
            ? 5
            : 2);
  const migrationLeadYears =
    asset.asset_type === 'certificate' || asset.asset_type === 'key'
      ? 3
      : asset.asset_type === 'protocol'
        ? 2
        : isEphemeral
          ? 0.5
          : 1.5;
  const marginYears =
    asset.hndl_margin_years ??
    Math.round((threatHorizon - (shelfLifeYears + migrationLeadYears)) * 10) / 10;

  if (asset.hndl_urgency) {
    return { urgency: asset.hndl_urgency, shelfLifeYears, migrationLeadYears, marginYears };
  }
  if (asset.pqc_status === 'quantum_safe' || asset.pqc_status === 'hybrid_ready') {
    return { urgency: 'quantum_safe', shelfLifeYears, migrationLeadYears, marginYears };
  }
  if (asset.pqc_status === 'deprecated_now') {
    return { urgency: 'immediate_hndl', shelfLifeYears, migrationLeadYears, marginYears };
  }
  if (isEphemeral) {
    return { urgency: 'ephemeral_low_risk', shelfLifeYears, migrationLeadYears, marginYears };
  }
  if (isTlsMinFloor) {
    return { urgency: 'plan_transition', shelfLifeYears, migrationLeadYears, marginYears };
  }
  if (
    marginYears < 0 &&
    (asset.primitive === 'kem' ||
      asset.primitive === 'tls' ||
      asset.asset_type === 'protocol' ||
      isBackupOrVault)
  ) {
    return { urgency: 'immediate_hndl', shelfLifeYears, migrationLeadYears, marginYears };
  }
  if (marginYears <= 0 || isAuthOrRoot) {
    return { urgency: 'urgent_migration', shelfLifeYears, migrationLeadYears, marginYears };
  }
  return { urgency: 'plan_transition', shelfLifeYears, migrationLeadYears, marginYears };
}

export interface PqcSummaryMetrics {
  totalAssets: number;
  safeOrHybrid: number;
  vulnerable2030: number;
  deprecatedNow: number;
  hndlImmediate: number;
  hndlUrgent: number;
  hndlPlanTransition: number;
  hndlNoiseSuppressed: number;
  readinessPct: number | null;
  tlsTotal: number;
  tlsHybridPassing: number;
}

/** Computes honest CBOM, HNDL urgency, and TLS readiness metrics without conflating empty scans with pass. */
export function summarizePqcReadiness(
  assets: readonly PqcAssetItem[],
  probes: readonly PqcTlsProbeItem[]
): PqcSummaryMetrics {
  const safeOrHybrid = assets.filter(
    (a) => a.pqc_status === 'quantum_safe' || a.pqc_status === 'hybrid_ready'
  ).length;
  const vulnerable2030 = assets.filter((a) => a.pqc_status === 'vulnerable_2030').length;
  const deprecatedNow = assets.filter((a) => a.pqc_status === 'deprecated_now').length;
  let hndlImmediate = 0;
  let hndlUrgent = 0;
  let hndlPlanTransition = 0;
  let hndlNoiseSuppressed = 0;
  for (const asset of assets) {
    const tier = classifyAssetHndl(asset).urgency;
    if (tier === 'immediate_hndl') hndlImmediate += 1;
    else if (tier === 'urgent_migration') hndlUrgent += 1;
    else if (tier === 'plan_transition') hndlPlanTransition += 1;
    else if (tier === 'ephemeral_low_risk') hndlNoiseSuppressed += 1;
  }
  const readinessPct = assets.length > 0 ? Math.round((safeOrHybrid / assets.length) * 100) : null;
  const tlsHybridPassing = probes.filter(
    (p) =>
      p.pqc_hybrid_negotiated ||
      p.cnsa2_verdict === 'compliant' ||
      p.cnsa2_verdict === 'hybrid_ready'
  ).length;
  return {
    totalAssets: assets.length,
    safeOrHybrid,
    vulnerable2030,
    deprecatedNow,
    hndlImmediate,
    hndlUrgent,
    hndlPlanTransition,
    hndlNoiseSuppressed,
    readinessPct,
    tlsTotal: probes.length,
    tlsHybridPassing,
  };
}

/** Builds a deterministic CycloneDX 1.7 CBOM JSON export from visible PQC inventory assets. */
export function buildCbomExportJson(
  assets: readonly PqcAssetItem[],
  probes: readonly PqcTlsProbeItem[]
): string {
  return JSON.stringify(
    {
      bomFormat: 'CycloneDX',
      specVersion: '1.7',
      generatedBy: 'Panoptes PQC Readiness',
      generatedAt: new Date().toISOString(),
      cryptoAssets: assets.map((a) => ({
        id: a.id,
        source_path: a.source_path.text,
        line_number: a.line_number,
        asset_type: a.asset_type,
        algorithm: a.algorithm.text,
        key_size_bits: a.key_size_bits,
        primitive: a.primitive,
        pqc_status: a.pqc_status,
        cnsa2_target: a.cnsa2_target?.text ?? null,
        observed_at: a.observed_at,
      })),
      tlsProbes: probes.map((p) => ({
        hostname: p.hostname.text,
        port: p.port,
        tls_version: p.tls_version?.text ?? null,
        key_exchange_group: p.key_exchange_group?.text ?? null,
        key_exchange_code: p.key_exchange_code,
        pqc_hybrid_negotiated: p.pqc_hybrid_negotiated,
        cnsa2_verdict: p.cnsa2_verdict,
        probed_at: p.probed_at,
      })),
    },
    null,
    2
  );
}

/** Builds a clean, ASCII-only executive Markdown summary of PQC readiness and TLS 1.3 probes. */
export function buildPqcSummaryMarkdown(
  assets: readonly PqcAssetItem[],
  probes: readonly PqcTlsProbeItem[],
  generatedAtIso = new Date().toISOString()
): string {
  const metrics = summarizePqcReadiness(assets, probes);
  const lines: string[] = [
    '# Panoptes PQC Readiness Summary',
    '',
    `- Generated (UTC): ${generatedAtIso}`,
    `- Standard target: CNSA 2.0 and NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA)`,
    `- CBOM readiness: ${metrics.readinessPct !== null ? `${metrics.readinessPct}% (${metrics.safeOrHybrid} of ${metrics.totalAssets} safe or hybrid)` : 'Not run'}`,
    `- Deprecated now (P0): ${metrics.deprecatedNow}`,
    `- Vulnerable 2030 (P2): ${metrics.vulnerable2030}`,
    `- Safe / hybrid (P3): ${metrics.safeOrHybrid}`,
    `- Live TLS 1.3 X25519MLKEM768 probes: ${metrics.tlsTotal > 0 ? `${metrics.tlsHybridPassing} / ${metrics.tlsTotal} hybrid negotiated` : 'Not run'}`,
    '',
  ];

  if (assets.length > 0) {
    lines.push('## CBOM Cryptographic Inventory', '');
    for (const asset of assets.slice(0, 15)) {
      const bits = asset.key_size_bits !== null ? ` (${asset.key_size_bits} bit)` : '';
      const loc =
        asset.line_number !== null
          ? `${asset.source_path.text}:${asset.line_number}`
          : asset.source_path.text;
      const target = asset.cnsa2_target?.text ?? 'Review algorithm';
      lines.push(
        `- **${asset.algorithm.text}${bits}** [${pqcStatusLabel(asset.pqc_status)}] -- ${loc} -> Target: ${target}`
      );
    }
    if (assets.length > 15) {
      lines.push(`- ... and ${assets.length - 15} additional CBOM assets`);
    }
    lines.push('');
  }

  if (probes.length > 0) {
    lines.push('## Live TLS 1.3 Endpoint Probes', '');
    for (const probe of probes.slice(0, 15)) {
      const group = probe.key_exchange_group?.text ?? 'Not negotiated';
      lines.push(
        `- **${probe.hostname.text}:${probe.port}** -- ${probe.tls_version?.text ?? 'Unknown'} | Group: ${group} | Verdict: ${pqcStatusLabel(probe.cnsa2_verdict)}`
      );
    }
    lines.push('');
  }

  lines.push(
    '> Boundary notice: Summarizes recorded Panoptes CBOM inventory and TLS 1.3 probe receipts. Unexecuted checks remain Not run.',
    ''
  );
  return lines.join('\n');
}

type View = 'cbom' | 'tls' | 'migration';

export function PqcReadinessScreen(): ReactNode {
  const { api, account, analytics } = useApp();
  const isAdmin = account.role === 'admin';
  const [view, setView] = useState<View>('cbom');

  const [statusFilter, setStatusFilter] = useState('');
  const [hndlFilter, setHndlFilter] = useState('');
  const [primitiveFilter, setPrimitiveFilter] = useState('');
  const [typeFilter, setTypeFilter] = useState('');
  const [searchQuery, setSearchQuery] = useState('');

  const statusRef = useRef<HTMLSelectElement>(null);
  const statusId = useId();
  const hndlId = useId();
  const primitiveId = useId();
  const typeId = useId();
  const searchId = useId();

  const action = useAction();

  const inventoryLoad = useLoad(
    () => api.call(PARITY_V2_CAPABILITIES.pqcInventoryList, { limit: 200 }, pqcInventoryListSchema),
    account.id
  );
  const probesLoad = useLoad(
    () => api.call(PARITY_V2_CAPABILITIES.pqcTlsProbesList, { limit: 100 }, pqcTlsProbesListSchema),
    account.id
  );
  const cbomSnapshotsLoad = useLoad(
    () =>
      api
        .call(
          PARITY_V2_CAPABILITIES.sbomSnapshotsList,
          { format: 'cbom_cyclonedx_1_7', limit: 1 },
          sbomSnapshotsListSchema
        )
        .catch(() => null),
    account.id
  );

  const notWired =
    isCapabilityNotWired(inventoryLoad.error) && isCapabilityNotWired(probesLoad.error);

  const assets = inventoryLoad.data?.items ?? [];
  const probes = probesLoad.data?.items ?? [];
  const metrics = summarizePqcReadiness(assets, probes);
  const cbomVulnRaw = cbomSnapshotsLoad.data?.items[0]?.vuln_summary?.text;
  const cbomVulnSummary = cbomVulnRaw
    ? (safeJsonParse(cbomVulnRaw) as Record<string, unknown> | null)
    : null;
  const reportedHndlImmediate =
    typeof cbomVulnSummary?.hndl_immediate === 'number'
      ? cbomVulnSummary.hndl_immediate
      : metrics.hndlImmediate;
  const reportedHndlReadiness =
    typeof cbomVulnSummary?.hndl_readiness_score === 'number'
      ? cbomVulnSummary.hndl_readiness_score
      : metrics.readinessPct;

  const q = searchQuery.trim().toLowerCase();
  const filteredAssets = assets.filter((a) => {
    if (statusFilter && a.pqc_status !== statusFilter) return false;
    if (hndlFilter && classifyAssetHndl(a).urgency !== hndlFilter) return false;
    if (primitiveFilter && a.primitive !== primitiveFilter) return false;
    if (typeFilter && a.asset_type !== typeFilter) return false;
    if (
      q &&
      !a.algorithm.text.toLowerCase().includes(q) &&
      !a.source_path.text.toLowerCase().includes(q)
    ) {
      return false;
    }
    return true;
  });

  const hasFilters = !!(statusFilter || hndlFilter || primitiveFilter || typeFilter || searchQuery);

  function clearFilters(): void {
    setStatusFilter('');
    setHndlFilter('');
    setPrimitiveFilter('');
    setTypeFilter('');
    setSearchQuery('');
    statusRef.current?.focus();
  }

  function runPqcScan(): void {
    action.run(async () => {
      const res = await api.call(
        PARITY_V2_CAPABILITIES.pqcScanRun,
        { mode: 'all' },
        launchedScanJobsSchema
      );
      inventoryLoad.reload();
      probesLoad.reload();
      const count = res.jobs.length;
      return `Queued ${count} PQC codebase CBOM inventory and TLS 1.3 X25519MLKEM768 probe ${count === 1 ? 'job' : 'jobs'}.`;
    });
  }

  function downloadCbom(): void {
    const day = new Date().toISOString().slice(0, 10);
    downloadTextFile(`panoptes-cbom-${day}.json`, buildCbomExportJson(assets, probes));
    action.announce('Downloaded CycloneDX 1.7 CBOM JSON snapshot.');
  }

  function copySummary(): void {
    const markdown = buildPqcSummaryMarkdown(assets, probes);
    void copyTextSafely(markdown).then((outcome) => {
      if (outcome === 'copied' || outcome === 'fallback') {
        action.announce('Copied summary as Markdown.');
      } else {
        action.announce(
          'Clipboard unavailable in this browser. Use Download CBOM or Print instead.'
        );
      }
    });
  }

  const p0Items = assets.filter((a) => a.pqc_status === 'deprecated_now');
  const p1TlsItems = probes.filter(
    (p) => p.cnsa2_verdict === 'legacy_insecure' || p.cnsa2_verdict === 'classical_only'
  );
  const p2Items = assets.filter((a) => a.pqc_status === 'vulnerable_2030');
  const p3Items = assets.filter(
    (a) => a.pqc_status === 'hybrid_ready' || a.pqc_status === 'quantum_safe'
  );

  return (
    <div className="parity-page">
      <PrintBriefingHeader
        title="Post-quantum cryptography readiness"
        subtitle={`CNSA 2.0 / NIST FIPS 203-205 CBOM readiness: ${metrics.readinessPct !== null ? `${metrics.readinessPct}%` : 'Not run'}`}
      />
      <ScreenHeader
        title="PQC readiness"
        chips={
          <>
            <li>CNSA 2.0 &amp; NIST FIPS 203 / 204 / 205</li>
            <li>
              CBOM readiness:{' '}
              {metrics.readinessPct !== null ? `${metrics.readinessPct}%` : 'Not run'}
            </li>
          </>
        }
      >
        <Button
          onClick={() => {
            inventoryLoad.reload();
            probesLoad.reload();
          }}
          busy={inventoryLoad.loading || probesLoad.loading}
        >
          <ArrowClockwise size={16} aria-hidden="true" />
          Refresh
        </Button>
        <Button onClick={copySummary}>
          <Copy size={16} aria-hidden="true" />
          Copy summary (Markdown)
        </Button>
        <Button onClick={downloadCbom} disabled={assets.length === 0 && probes.length === 0}>
          <DownloadSimple size={16} aria-hidden="true" />
          Download CBOM
        </Button>
        {isAdmin ? (
          <Button variant="primary" busy={action.busy} busyLabel="Queueing..." onClick={runPqcScan}>
            <Play size={16} aria-hidden="true" />
            Run PQC scan
          </Button>
        ) : null}
      </ScreenHeader>

      {notWired ? (
        <div className="v2-callout" data-tone="warn" role="status">
          <span className="[overflow-wrap:anywhere]">
            PQC inventory and TLS 1.3 probe capabilities are not enabled on this API instance yet.
            Enable <code>PANOPTES_SCANNER_PQC_ENABLED=true</code> to populate live CBOM and{' '}
            <code>X25519MLKEM768</code> probe results.
          </span>
          <StatusPill tone="neutral">Not run</StatusPill>
        </div>
      ) : null}

      {action.feedback}

      <KpiStrip
        label="Post-quantum cryptography readiness totals"
        items={[
          { term: 'CBOM assets', value: metrics.totalAssets },
          {
            term: 'Safe / hybrid',
            value: metrics.safeOrHybrid,
            tone: metrics.safeOrHybrid > 0 ? 'go' : 'neutral',
          },
          {
            term: 'Vulnerable (2030)',
            value: metrics.vulnerable2030,
            tone: metrics.vulnerable2030 > 0 ? 'warn' : 'neutral',
          },
          {
            term: 'Deprecated now',
            value: metrics.deprecatedNow,
            tone: metrics.deprecatedNow > 0 ? 'stop' : 'neutral',
          },
          {
            term: 'HNDL immediate',
            value: metrics.totalAssets > 0 ? reportedHndlImmediate : 'Not run',
            tone: metrics.totalAssets === 0 ? 'neutral' : reportedHndlImmediate > 0 ? 'stop' : 'go',
          },
          {
            term: 'HNDL readiness',
            value: reportedHndlReadiness !== null ? `${reportedHndlReadiness}%` : 'Not run',
            tone:
              reportedHndlReadiness === null
                ? 'neutral'
                : reportedHndlReadiness >= 80
                  ? 'go'
                  : 'warn',
          },
          {
            term: 'TLS hybrid ML-KEM',
            value:
              metrics.tlsTotal > 0
                ? `${metrics.tlsHybridPassing} / ${metrics.tlsTotal}`
                : 'Not run',
            tone:
              metrics.tlsTotal === 0
                ? 'neutral'
                : metrics.tlsHybridPassing === metrics.tlsTotal
                  ? 'go'
                  : 'warn',
          },
        ]}
      />

      <section className="parity-panel" aria-label="CNSA 2.0 and NIST FIPS transition milestones">
        <div className="parity-panel-head">
          <h2>CNSA 2.0 &amp; NIST FIPS 203-205 milestones</h2>
          <span className="font-mono text-xs text-muted [overflow-wrap:anywhere]">
            ML-KEM (FIPS 203) &middot; ML-DSA (FIPS 204) &middot; SLH-DSA (FIPS 205)
          </span>
        </div>
        <div className="pqc-timeline">
          {CNSA2_MILESTONES.map((milestone, index) => {
            const tone: Tone =
              metrics.totalAssets === 0
                ? 'neutral'
                : index === 0
                  ? metrics.deprecatedNow > 0
                    ? 'stop'
                    : 'go'
                  : index === 1 && metrics.vulnerable2030 > 0
                    ? 'warn'
                    : 'neutral';
            return (
              <div key={milestone.date} className="pqc-milestone" data-tone={tone}>
                <div className="flex items-center justify-between gap-2">
                  <span className="pqc-milestone-year">{milestone.date}</span>
                  <StatusPill tone={tone}>
                    {metrics.totalAssets === 0
                      ? 'Not run'
                      : tone === 'go'
                        ? 'On track'
                        : tone === 'stop'
                          ? 'Action now'
                          : tone === 'warn'
                            ? 'Plan migration'
                            : 'Scheduled'}
                  </StatusPill>
                </div>
                <p className="text-sm font-medium text-ink">{milestone.title}</p>
                <p className="text-xs text-muted">{milestone.detail}</p>
              </div>
            );
          })}
        </div>
      </section>

      <div className="parity-segments" role="group" aria-label="PQC readiness views">
        <button type="button" aria-pressed={view === 'cbom'} onClick={() => setView('cbom')}>
          CBOM inventory ({assets.length})
        </button>
        <button type="button" aria-pressed={view === 'tls'} onClick={() => setView('tls')}>
          Live TLS 1.3 probes ({probes.length})
        </button>
        <button
          type="button"
          aria-pressed={view === 'migration'}
          onClick={() => setView('migration')}
        >
          Migration priority
        </button>
      </div>

      {view === 'cbom' ? (
        <section className="parity-panel" aria-label="Cryptographic bill of materials">
          <div className="parity-filters">
            <div className="parity-field">
              <Field label="PQC status" htmlFor={statusId}>
                <select
                  ref={statusRef}
                  id={statusId}
                  className={INPUT}
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value)}
                >
                  <option value="">All statuses</option>
                  {PQC_STATUSES.map((st) => (
                    <option key={st} value={st}>
                      {pqcStatusLabel(st)}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <div className="parity-field">
              <Field label="HNDL urgency" htmlFor={hndlId}>
                <select
                  id={hndlId}
                  className={INPUT}
                  value={hndlFilter}
                  onChange={(e) => setHndlFilter(e.target.value)}
                >
                  <option value="">All HNDL tiers</option>
                  {HNDL_URGENCY_TIERS.map((tier) => (
                    <option key={tier} value={tier}>
                      {hndlUrgencyLabel(tier)}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <div className="parity-field">
              <Field label="Primitive" htmlFor={primitiveId}>
                <select
                  id={primitiveId}
                  className={INPUT}
                  value={primitiveFilter}
                  onChange={(e) => setPrimitiveFilter(e.target.value)}
                >
                  <option value="">All primitives</option>
                  {PQC_PRIMITIVES.map((p) => (
                    <option key={p} value={p}>
                      {label(p)}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <div className="parity-field">
              <Field label="Asset type" htmlFor={typeId}>
                <select
                  id={typeId}
                  className={INPUT}
                  value={typeFilter}
                  onChange={(e) => setTypeFilter(e.target.value)}
                >
                  <option value="">All types</option>
                  {PQC_ASSET_TYPES.map((t) => (
                    <option key={t} value={t}>
                      {label(t)}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <div className="parity-field-wide">
              <Field label="Filter algorithm or path" htmlFor={searchId}>
                <input
                  id={searchId}
                  type="search"
                  className={INPUT + ' ph-no-capture'}
                  placeholder="e.g. RSA-2048, ES256, tls.ts"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                />
              </Field>
            </div>
            {hasFilters ? <Button onClick={clearFilters}>Clear filters</Button> : null}
          </div>

          <TableFrame label="CBOM cryptographic assets">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Algorithm &amp; primitive
                </th>
                <th scope="col" className={TH}>
                  Location
                </th>
                <th scope="col" className={TH}>
                  PQC status
                </th>
                <th scope="col" className={TH}>
                  HNDL urgency (Mosca)
                </th>
                <th scope="col" className={TH}>
                  CNSA 2.0 target
                </th>
                <th scope="col" className={TH}>
                  Observed
                </th>
              </tr>
            </thead>
            <tbody className="ph-no-capture">
              <TableState
                columns={6}
                loading={inventoryLoad.loading && inventoryLoad.data === null}
                error={
                  inventoryLoad.error && !notWired ? (
                    <div className="flex flex-wrap items-center gap-2">
                      <ErrorNotice
                        code={inventoryLoad.error}
                        surface="page"
                        capability={PARITY_V2_CAPABILITIES.pqcInventoryList}
                        analytics={analytics}
                      />
                      <Button onClick={inventoryLoad.reload}>Retry</Button>
                    </div>
                  ) : null
                }
                empty={!inventoryLoad.loading && filteredAssets.length === 0}
                emptyText={
                  assets.length === 0
                    ? 'No cryptographic assets inventoried yet. Enable PANOPTES_SCANNER_PQC_ENABLED or run panoptes scan --engines hndl-pqc.'
                    : 'No cryptographic assets match these filters. Clear the filters to review the full CBOM.'
                }
              />
              {filteredAssets.map((asset) => {
                const hndl = classifyAssetHndl(asset);
                return (
                  <tr key={asset.id}>
                    <DataCell label="Algorithm" className={TD}>
                      <div className="font-mono text-xs font-medium text-ink [overflow-wrap:anywhere]">
                        <Text value={asset.algorithm} />
                        {asset.key_size_bits !== null ? ` (${asset.key_size_bits} bit)` : ''}
                      </div>
                      <div className="text-xs text-muted">
                        {label(asset.asset_type)} &middot; {label(asset.primitive)}
                      </div>
                    </DataCell>
                    <DataCell
                      label="Location"
                      className={TD + ' font-mono text-xs text-muted [overflow-wrap:anywhere]'}
                    >
                      <Text value={asset.source_path} />
                      {asset.line_number !== null ? `:${asset.line_number}` : ''}
                    </DataCell>
                    <DataCell label="PQC status" className={TD}>
                      <StatusPill tone={pqcStatusTone(asset.pqc_status)} dot>
                        {pqcStatusLabel(asset.pqc_status)}
                      </StatusPill>
                    </DataCell>
                    <DataCell label="HNDL urgency" className={TD}>
                      <StatusPill tone={hndlUrgencyTone(hndl.urgency)} dot>
                        {hndlUrgencyLabel(hndl.urgency)}
                      </StatusPill>
                      <div className="mt-1 font-mono text-xs text-muted">
                        Shelf {hndl.shelfLifeYears}y &middot; Margin{' '}
                        {hndl.marginYears >= 0 ? `+${hndl.marginYears}y` : `${hndl.marginYears}y`}
                      </div>
                    </DataCell>
                    <DataCell label="CNSA 2.0 target" className={TD + ' font-mono text-xs'}>
                      {asset.cnsa2_target ? (
                        <Text value={asset.cnsa2_target} />
                      ) : (
                        'Review algorithm'
                      )}
                    </DataCell>
                    <DataCell label="Observed" className={TD + ' whitespace-nowrap text-xs'}>
                      {formatTime(asset.observed_at)}
                    </DataCell>
                  </tr>
                );
              })}
            </tbody>
          </TableFrame>
        </section>
      ) : null}

      {view === 'tls' ? (
        <section
          className="parity-panel"
          aria-label="Live TLS 1.3 post-quantum key exchange probes"
        >
          <div className="parity-panel-head">
            <h2 className="inline-flex items-center gap-2">
              <LockKey size={16} aria-hidden="true" />
              Live TLS 1.3 X25519MLKEM768 endpoint probes
            </h2>
            <span className="font-mono text-xs text-muted">Group code 0x11ec (4588)</span>
          </div>
          <p className="text-sm text-muted">
            Allowlisted watched domains are probed over HTTPS using socket-pinned DNS validation to
            verify TLS 1.3, hybrid ML-KEM key exchange negotiation, and certificate algorithms.
          </p>
          <TableFrame label="TLS 1.3 PQC probes">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Endpoint
                </th>
                <th scope="col" className={TH}>
                  TLS &amp; cipher
                </th>
                <th scope="col" className={TH}>
                  Key exchange group
                </th>
                <th scope="col" className={TH}>
                  Certificate key
                </th>
                <th scope="col" className={TH}>
                  CNSA 2.0 verdict
                </th>
                <th scope="col" className={TH}>
                  Probed
                </th>
              </tr>
            </thead>
            <tbody className="ph-no-capture">
              <TableState
                columns={6}
                loading={probesLoad.loading && probesLoad.data === null}
                error={
                  probesLoad.error && !notWired ? (
                    <div className="flex flex-wrap items-center gap-2">
                      <ErrorNotice
                        code={probesLoad.error}
                        surface="page"
                        capability={PARITY_V2_CAPABILITIES.pqcTlsProbesList}
                        analytics={analytics}
                      />
                      <Button onClick={probesLoad.reload}>Retry</Button>
                    </div>
                  ) : null
                }
                empty={!probesLoad.loading && probes.length === 0}
                emptyText="No TLS 1.3 PQC probes have run yet. Configure PANOPTES_SCANNER_PQC_TLS_HOSTS on the scanner to probe watched domains."
              />
              {probes.map((probe) => (
                <tr key={probe.id}>
                  <DataCell label="Endpoint" className={TD + ' font-mono text-xs font-medium'}>
                    <Text value={probe.hostname} />:{probe.port}
                  </DataCell>
                  <DataCell label="TLS & cipher" className={TD + ' font-mono text-xs'}>
                    <div>{probe.tls_version ? <Text value={probe.tls_version} /> : 'Unknown'}</div>
                    <div className="text-muted">
                      {probe.cipher_suite ? <Text value={probe.cipher_suite} /> : '-'}
                    </div>
                  </DataCell>
                  <DataCell label="Key exchange" className={TD + ' font-mono text-xs'}>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span>
                        {probe.key_exchange_group ? (
                          <Text value={probe.key_exchange_group} />
                        ) : (
                          'Not negotiated'
                        )}
                      </span>
                      {probe.pqc_hybrid_negotiated ? (
                        <StatusPill tone="go" dot>
                          Hybrid PQC
                        </StatusPill>
                      ) : null}
                    </div>
                    {probe.key_exchange_code !== null ? (
                      <div className="text-muted">
                        0x{probe.key_exchange_code.toString(16).padStart(4, '0')}
                      </div>
                    ) : null}
                  </DataCell>
                  <DataCell label="Certificate" className={TD + ' font-mono text-xs text-muted'}>
                    <div>
                      {probe.cert_key_alg ? <Text value={probe.cert_key_alg} /> : '-'}
                      {probe.cert_key_bits !== null ? ` ${probe.cert_key_bits}b` : ''}
                    </div>
                    <div>{probe.cert_sig_alg ? <Text value={probe.cert_sig_alg} /> : ''}</div>
                  </DataCell>
                  <DataCell label="Verdict" className={TD}>
                    <StatusPill tone={pqcStatusTone(probe.cnsa2_verdict)} dot>
                      {pqcStatusLabel(probe.cnsa2_verdict)}
                    </StatusPill>
                    {probe.error ? (
                      <div className="mt-1 text-xs text-danger">
                        <Text value={probe.error} />
                      </div>
                    ) : null}
                  </DataCell>
                  <DataCell label="Probed" className={TD + ' whitespace-nowrap text-xs'}>
                    {formatTime(probe.probed_at)}
                  </DataCell>
                </tr>
              ))}
            </tbody>
          </TableFrame>
        </section>
      ) : null}

      {view === 'migration' ? (
        <section className="parity-panel" aria-label="Post-quantum migration priorities">
          <div className="parity-panel-head">
            <h2 className="inline-flex items-center gap-2">
              <Key size={16} aria-hidden="true" />
              Crypto-agility migration priorities
            </h2>
            <span className="font-mono text-xs text-muted">
              Ordered by harvest-now decrypt-later risk
            </span>
          </div>
          <div className="v2-card-grid">
            <article className="v2-card">
              <div className="v2-card-head">
                <h3 className="v2-card-title">P0: Deprecated now</h3>
                <StatusPill tone={p0Items.length > 0 ? 'stop' : 'neutral'} dot>
                  {p0Items.length} assets
                </StatusPill>
              </div>
              <p className="v2-card-body">
                Replace SHA-1, MD5, RC4, 3DES, TLS 1.0/1.1, and RSA keys under 2048 bits
                immediately.
              </p>
            </article>
            <article className="v2-card">
              <div className="v2-card-head">
                <h3 className="v2-card-title">P1: Public TLS hybrid KEM</h3>
                <StatusPill tone={p1TlsItems.length > 0 ? 'warn' : 'neutral'} dot>
                  {p1TlsItems.length} endpoints
                </StatusPill>
              </div>
              <p className="v2-card-body">
                Enable TLS 1.3 with X25519MLKEM768 (FIPS 203) on edge proxies and ingress
                controllers to mitigate harvest-now, decrypt-later collection.
              </p>
            </article>
            <article className="v2-card">
              <div className="v2-card-head">
                <h3 className="v2-card-title">P2: 2030 asymmetric roadmap</h3>
                <StatusPill tone={p2Items.length > 0 ? 'warn' : 'neutral'} dot>
                  {p2Items.length} assets
                </StatusPill>
              </div>
              <p className="v2-card-body">
                Abstract JWT signing, SSH keys, and PKI certificates behind crypto-agile libraries
                targeting ML-DSA (FIPS 204) and SLH-DSA (FIPS 205).
              </p>
            </article>
            <article className="v2-card">
              <div className="v2-card-head">
                <h3 className="v2-card-title">P3: Quantum-safe &amp; hybrid</h3>
                <StatusPill tone={p3Items.length > 0 ? 'go' : 'neutral'} dot>
                  {p3Items.length} verified
                </StatusPill>
              </div>
              <p className="v2-card-body">
                Assets already using AES-256-GCM, SHA-384/512, ML-KEM, ML-DSA, or SLH-DSA remain on
                continuous CBOM monitoring.
              </p>
            </article>
          </div>
        </section>
      ) : null}
    </div>
  );
}

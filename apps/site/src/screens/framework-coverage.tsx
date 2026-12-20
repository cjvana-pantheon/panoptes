// 7-Framework Compliance Scorecard, SLA Rules, and SHA-256 Audit Evidence Bundle panel
// (controls.framework_coverage, controls.mapping_set, compliance.scorecard_get,
// compliance.sla_list/set, compliance.evidence_export).
// Embedded on the Control evidence (/controls) screen.
import { ArrowClockwise, DownloadSimple, PencilSimple, Plus } from '@phosphor-icons/react';
import { COMPLIANCE_FRAMEWORKS, type ComplianceFramework } from '@panoptes/core';
import { type FormEvent, type ReactNode, useId, useState } from 'react';
import { z } from 'zod';
import { FINDING_SOURCES, SEVERITIES, label } from '../enums.js';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import {
  Button,
  DataCell,
  Dialog,
  ErrorNotice,
  Field,
  INPUT,
  Mark,
  TD,
  TH,
  TableFrame,
  TableState,
  Text,
  useApp,
} from '../ui.js';
import { outside, useAction } from './workflow-ui.js';
import { KpiStrip, StatusPill, type Tone, downloadTextFile } from './parity-ui.js';
import {
  FRAMEWORK_LABELS,
  PARITY_V2_CAPABILITIES,
  type ComplianceScorecardFramework,
  type ComplianceSlaRuleItem,
  complianceEvidenceExportResultSchema,
  complianceScorecardSchema,
  complianceSlaListSchema,
  isCapabilityNotWired,
  sha256Hex,
} from './parity-v2-api.js';
import './parity.css';
import './parity-v2.css';

export const SEVEN_FRAMEWORKS: readonly [ComplianceFramework, string][] = COMPLIANCE_FRAMEWORKS.map(
  (id) => [id, FRAMEWORK_LABELS[id]]
);
const CONTROL_ID_PATTERN = /^[A-Za-z0-9._-]{1,40}$/;
const DESK_CONTROL_ID_PATTERN = /^[A-Z0-9.-]{1,40}$/;
const RULE_PREFIX_PATTERN = /^[A-Za-z0-9._:/@+#~=-]{1,300}$/;

const DEFAULT_SLA_ROWS: readonly Omit<ComplianceSlaRuleItem, 'id'>[] = [
  {
    framework: null,
    severity: 'critical',
    remediate_within_hours: 72,
    retest_within_hours: 24,
    escalate_at_pct: 80,
  },
  {
    framework: null,
    severity: 'high',
    remediate_within_hours: 336,
    retest_within_hours: 72,
    escalate_at_pct: 80,
  },
  {
    framework: null,
    severity: 'medium',
    remediate_within_hours: 720,
    retest_within_hours: 168,
    escalate_at_pct: 80,
  },
  {
    framework: null,
    severity: 'low',
    remediate_within_hours: 2160,
    retest_within_hours: 336,
    escalate_at_pct: 80,
  },
  {
    framework: null,
    severity: 'info',
    remediate_within_hours: 4320,
    retest_within_hours: 720,
    escalate_at_pct: 80,
  },
];

const legacyCoverageSchema = z.object({
  as_of: z.string(),
  note: z.string(),
  frameworks: z.array(
    z.object({
      framework: z.enum(COMPLIANCE_FRAMEWORKS),
      total_controls: z.int(),
      failing_controls: z.int(),
      passing_controls: z.int(),
      unverified_controls: z.int(),
      open_findings: z.int(),
      controls: z.array(
        z.object({
          control_id: z.string(),
          control_title: outside,
          desk_control_id: z.string().nullable(),
          desk_approved_evidence: z.int(),
          rule_prefixes: z.array(z.string()),
          open_findings: z.int(),
          accepted_risk_findings: z.int(),
          status: z.enum(['failing', 'passing', 'unverified']),
        })
      ),
    })
  ),
});

export function controlStatusTone(status: string): Tone {
  if (status === 'passing' || status === 'pass') return 'go';
  if (status === 'warn') return 'warn';
  if (status === 'failing' || status === 'fail') return 'stop';
  return 'neutral';
}

export function controlStatusLabel(status: string): string {
  if (status === 'unverified' || status === 'not_run') return 'Not run';
  if (status === 'passing' || status === 'pass') return 'Pass';
  if (status === 'failing' || status === 'fail') return 'Fail';
  return label(status);
}

/** Computes readiness % honestly; returns null when no controls have been evaluated. */
export function frameworkReadinessPct(fw: ComplianceScorecardFramework | null): number | null {
  if (!fw) return null;
  const evaluated = fw.passing_controls + fw.failing_controls + (fw.warn_controls ?? 0);
  if (evaluated === 0) return null;
  if (fw.readiness_pct !== null && fw.readiness_pct !== undefined) {
    return Math.round(fw.readiness_pct);
  }
  return Math.round((fw.passing_controls / evaluated) * 100);
}

/** Builds a deterministic audit evidence bundle with SHA-256 hash when server export is unavailable. */
export async function buildAuditEvidenceBundle(
  framework: ComplianceFramework,
  fw: ComplianceScorecardFramework | null,
  slaRules: readonly Omit<ComplianceSlaRuleItem, 'id'>[],
  format: 'markdown' | 'json'
): Promise<{ content: string; digest: string }> {
  const generatedAt = new Date().toISOString();
  const name = FRAMEWORK_LABELS[framework];
  const readiness = frameworkReadinessPct(fw);
  const content =
    format === 'json'
      ? JSON.stringify(
          {
            product: 'Panoptes',
            bundle: 'Audit Evidence Bundle',
            framework,
            framework_name: name,
            generated_at: generatedAt,
            boundary:
              'Automated evidence rollup from Panoptes scanners, posture checks, and approved control references. Not an external legal certification.',
            summary: fw
              ? {
                  total_controls: fw.total_controls,
                  passing_controls: fw.passing_controls,
                  failing_controls: fw.failing_controls,
                  unverified_controls: fw.unverified_controls,
                  open_findings: fw.open_findings,
                  sla_breaches: fw.sla_breaches,
                  readiness_pct: readiness,
                }
              : { status: 'not_run' },
            sla_rules: slaRules,
            controls: (fw?.controls ?? []).map((c) => ({
              control_id: c.control_id,
              control_title: c.control_title.text,
              status: c.status,
              open_findings: c.open_findings,
              accepted_risk_findings: c.accepted_risk_findings,
              rule_prefixes: c.rule_prefixes,
            })),
          },
          null,
          2
        )
      : [
          `# Panoptes Audit Evidence Bundle: ${name}`,
          '',
          `- Generated (UTC): ${generatedAt}`,
          `- Framework: ${name} (${framework})`,
          `- Automated readiness: ${readiness !== null ? `${readiness}%` : 'Not run'}`,
          `- Controls: ${fw ? `${fw.passing_controls} pass, ${fw.failing_controls} fail, ${fw.unverified_controls} not run (${fw.total_controls} total)` : 'No controls evaluated yet'}`,
          '',
          '## Control Status',
          '',
          ...(fw && fw.controls.length > 0
            ? fw.controls.map(
                (c) =>
                  `- **${c.control_id}** (${controlStatusLabel(c.status)}): ${c.control_title.text} -- ${c.open_findings} open findings`
              )
            : ['No control mappings evaluated for this framework yet.']),
          '',
          '## Remediation SLA Rules',
          '',
          ...slaRules.map(
            (r) =>
              `- ${label(r.severity)}: remediate within ${r.remediate_within_hours} h, retest within ${r.retest_within_hours} h (escalate at ${r.escalate_at_pct}%)`
          ),
          '',
          '> Boundary notice: Automated control checks and manual evidence references support audit preparation and do not constitute third-party certification.',
          '',
        ].join('\n');
  const digest = await sha256Hex(content);
  return { content, digest };
}

export function FrameworkCoveragePanel(): ReactNode {
  const { api, account, analytics } = useApp();
  const isAdmin = account.role === 'admin';
  const [selected, setSelected] = useState<ComplianceFramework>('soc2');
  const [dialogOpen, setDialogOpen] = useState(false);
  const [slaOpen, setSlaOpen] = useState(false);
  const [lastExportDigest, setLastExportDigest] = useState<string | null>(null);

  const [mControlId, setMControlId] = useState('');
  const [mTitle, setMTitle] = useState('');
  const [mDeskId, setMDeskId] = useState('');
  const [mRulePrefix, setMRulePrefix] = useState('');
  const [mSource, setMSource] = useState('');
  const [mNotes, setMNotes] = useState('');
  const [mappingError, setMappingError] = useState<string | null>(null);

  // SLA edit form
  const [slaSeverity, setSlaSeverity] = useState<(typeof SEVERITIES)[number]>('critical');
  const [slaRemediateHours, setSlaRemediateHours] = useState('72');
  const [slaRetestHours, setSlaRetestHours] = useState('24');
  const [slaEscalatePct, setSlaEscalatePct] = useState('80');
  const [slaError, setSlaError] = useState<string | null>(null);

  const cId = useId();
  const tId = useId();
  const dId = useId();
  const rId = useId();
  const sId = useId();
  const nId = useId();
  const slaSevId = useId();
  const slaRemId = useId();
  const slaRetestId = useId();
  const slaEscId = useId();

  const action = useAction();
  const mappingAction = useAction();
  const slaAction = useAction();

  // Prefer Wave 2 7-framework scorecard when wired; fall back cleanly to Wave 1 framework_coverage.
  const scorecardLoad = useLoad(
    () => api.call(PARITY_V2_CAPABILITIES.complianceScorecardGet, {}, complianceScorecardSchema),
    account.id
  );
  const legacyState = useLoad(
    () => api.call('controls.framework_coverage', { framework: selected }, legacyCoverageSchema),
    selected
  );
  const slaLoad = useLoad(
    () => api.call(PARITY_V2_CAPABILITIES.complianceSlaList, {}, complianceSlaListSchema),
    account.id
  );

  const scorecardByFramework = new Map<ComplianceFramework, ComplianceScorecardFramework>();
  for (const item of scorecardLoad.data?.frameworks ?? []) {
    scorecardByFramework.set(item.framework, item);
  }
  const legacyFw = legacyState.data?.frameworks[0];
  if (legacyFw && !scorecardByFramework.has(legacyFw.framework)) {
    scorecardByFramework.set(legacyFw.framework, {
      ...legacyFw,
      warn_controls: 0,
      sla_breaches: 0,
      readiness_pct: null,
      controls: legacyFw.controls.map((c) => ({ ...c, sla_breaches: 0 })),
    });
  }

  const fw = scorecardByFramework.get(selected) ?? null;
  const slaRules: readonly Omit<ComplianceSlaRuleItem, 'id'>[] =
    slaLoad.data && slaLoad.data.items.length > 0 ? slaLoad.data.items : DEFAULT_SLA_ROWS;
  const slaUsingDefaults = !slaLoad.data || isCapabilityNotWired(slaLoad.error);

  function openMappingDialog(): void {
    mappingAction.reset();
    setMappingError(null);
    setDialogOpen(true);
  }

  function closeMappingDialog(): void {
    if (mappingAction.busy) return;
    mappingAction.reset();
    setMappingError(null);
    setDialogOpen(false);
  }

  function saveMapping(event: FormEvent): void {
    event.preventDefault();
    const control_id = mControlId.trim();
    const control_title = mTitle.trim();
    const rule_prefix = mRulePrefix.trim();
    const desk_control_id = mDeskId.trim();
    if (!control_id || !control_title || !rule_prefix) {
      setMappingError('Enter a control ID, control title, and rule prefix.');
      return;
    }
    if (!CONTROL_ID_PATTERN.test(control_id)) {
      setMappingError(
        'Control ID must be 1 to 40 characters using letters, numbers, dots, underscores, or hyphens.'
      );
      return;
    }
    if (!RULE_PREFIX_PATTERN.test(rule_prefix)) {
      setMappingError('Rule prefix cannot contain spaces or control characters.');
      return;
    }
    if (desk_control_id && !DESK_CONTROL_ID_PATTERN.test(desk_control_id)) {
      setMappingError(
        'Desk control ID must use uppercase letters, numbers, dots, or hyphens (for example AC-2).'
      );
      return;
    }
    setMappingError(null);
    mappingAction.run(async () => {
      await api.call(
        'controls.mapping_set',
        {
          framework: selected,
          control_id,
          control_title,
          desk_control_id: desk_control_id ? desk_control_id : null,
          rule_prefix,
          finding_source: mSource ? mSource : null,
          enabled: true,
          notes: mNotes.trim() ? mNotes.trim() : null,
        },
        z.object({ id: z.guid() })
      );
      setDialogOpen(false);
      setMControlId('');
      setMTitle('');
      setMDeskId('');
      setMRulePrefix('');
      setMNotes('');
      setMappingError(null);
      legacyState.reload();
      scorecardLoad.reload();
      action.announce(`Saved mapping for ${control_id}.`);
    });
  }

  function saveSlaRule(event: FormEvent): void {
    event.preventDefault();
    const remediate = Number(slaRemediateHours);
    const retest = Number(slaRetestHours);
    const escalate = Number(slaEscalatePct);
    if (!Number.isInteger(remediate) || remediate < 1 || remediate > 8760) {
      setSlaError('Remediation window must be a whole number from 1 to 8760 hours.');
      return;
    }
    if (!Number.isInteger(retest) || retest < 1 || retest > 2160) {
      setSlaError('Retest window must be a whole number from 1 to 2160 hours.');
      return;
    }
    if (!Number.isInteger(escalate) || escalate < 10 || escalate > 99) {
      setSlaError('Escalation threshold must be a whole number from 10% to 99%.');
      return;
    }
    setSlaError(null);
    slaAction.run(async () => {
      await api.call(
        PARITY_V2_CAPABILITIES.complianceSlaSet,
        {
          framework: selected,
          severity: slaSeverity,
          remediate_within_hours: remediate,
          retest_within_hours: retest,
          escalate_at_pct: escalate,
        },
        z.object({ id: z.string() }).passthrough()
      );
      setSlaOpen(false);
      setSlaError(null);
      slaLoad.reload();
      action.announce(`Updated ${label(slaSeverity)} remediation SLA rule.`);
    });
  }

  function exportBundle(format: 'markdown' | 'json'): void {
    action.run(async () => {
      const ext = format === 'markdown' ? 'md' : 'json';
      const mime = format === 'markdown' ? 'text/markdown' : 'application/json';
      const day = new Date().toISOString().slice(0, 10);
      try {
        const res = await api.call(
          PARITY_V2_CAPABILITIES.complianceEvidenceExport,
          { framework: selected, format },
          complianceEvidenceExportResultSchema
        );
        downloadTextFile(`panoptes-evidence-${selected}-${day}.${ext}`, res.content.text, mime);
        setLastExportDigest(res.digest_sha256);
        return `Exported ${FRAMEWORK_LABELS[selected]} audit evidence bundle (${format.toUpperCase()}, SHA-256 ${res.digest_sha256.slice(0, 12)}...).`;
      } catch {
        const local = await buildAuditEvidenceBundle(selected, fw, slaRules, format);
        downloadTextFile(`panoptes-evidence-${selected}-${day}.${ext}`, local.content, mime);
        setLastExportDigest(local.digest);
        return `Exported ${FRAMEWORK_LABELS[selected]} evidence bundle (${format.toUpperCase()}, SHA-256 ${local.digest.slice(0, 12)}...).`;
      }
    });
  }

  return (
    <section className="parity-panel" aria-label="Compliance framework coverage">
      <div className="parity-panel-head">
        <div>
          <h2>Framework coverage</h2>
          <p className="text-xs text-muted">
            {scorecardLoad.data?.note ||
              legacyState.data?.note ||
              'Seven compliance frameworks evaluated deterministically against findings, posture checks, PQC probes, and approved evidence.'}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            onClick={() => {
              scorecardLoad.reload();
              legacyState.reload();
              slaLoad.reload();
            }}
            busy={scorecardLoad.loading || legacyState.loading}
            aria-label="Refresh framework coverage"
          >
            <ArrowClockwise size={15} aria-hidden="true" />
            Refresh
          </Button>
          <Button busy={action.busy} onClick={() => exportBundle('markdown')}>
            <DownloadSimple size={15} aria-hidden="true" />
            Export bundle (MD)
          </Button>
          <Button busy={action.busy} onClick={() => exportBundle('json')}>
            <DownloadSimple size={15} aria-hidden="true" />
            Export bundle (JSON)
          </Button>
          {isAdmin ? (
            <Button onClick={openMappingDialog}>
              <Plus size={15} aria-hidden="true" />
              Add mapping
            </Button>
          ) : null}
        </div>
      </div>

      {action.feedback}

      {lastExportDigest ? (
        <p className="break-all font-mono text-xs text-muted" role="status">
          Last audit evidence bundle SHA-256: {lastExportDigest}
        </p>
      ) : null}

      <div className="v2-card-grid" role="group" aria-label="Compliance frameworks">
        {SEVEN_FRAMEWORKS.map(([id, name]) => {
          const entry = scorecardByFramework.get(id) ?? null;
          const pct = frameworkReadinessPct(entry);
          const statusTone: Tone =
            pct === null ? 'neutral' : (entry?.failing_controls ?? 0) > 0 ? 'stop' : 'go';
          return (
            <button
              key={id}
              type="button"
              className="v2-card v2-card-interactive"
              aria-pressed={selected === id}
              onClick={() => setSelected(id)}
            >
              <div className="v2-card-head">
                <span className="v2-card-title">{name}</span>
                <StatusPill tone={statusTone} dot>
                  {pct !== null ? `${pct}%` : 'Not run'}
                </StatusPill>
              </div>
              <div className="sla-bar" aria-hidden="true">
                <div
                  className="sla-fill"
                  data-tone={statusTone}
                  style={{ width: `${pct ?? 0}%` }}
                />
              </div>
              <span className="v2-card-meta">
                {entry
                  ? `${entry.passing_controls} pass / ${entry.failing_controls} fail / ${entry.unverified_controls} not run`
                  : 'Select to inspect mappings'}
              </span>
            </button>
          );
        })}
      </div>

      {fw ? (
        <KpiStrip
          label="Framework coverage totals"
          items={[
            { term: 'Controls', value: fw.total_controls },
            {
              term: 'Passing',
              value: fw.passing_controls,
              tone: fw.passing_controls > 0 ? 'go' : 'neutral',
            },
            {
              term: 'Failing',
              value: fw.failing_controls,
              tone: fw.failing_controls > 0 ? 'stop' : 'neutral',
            },
            { term: 'Not run', value: fw.unverified_controls },
            { term: 'Open findings', value: fw.open_findings },
            {
              term: 'SLA breaches',
              value: fw.sla_breaches ?? 0,
              tone: (fw.sla_breaches ?? 0) > 0 ? 'stop' : 'neutral',
            },
          ]}
        />
      ) : null}

      <TableFrame label="Framework coverage controls">
        <thead>
          <tr>
            <th scope="col" className={TH}>
              Control
            </th>
            <th scope="col" className={TH}>
              Mapped rules
            </th>
            <th scope="col" className={TH}>
              Open findings
            </th>
            <th scope="col" className={TH}>
              Status
            </th>
          </tr>
        </thead>
        <tbody className="ph-no-capture">
          <TableState
            columns={4}
            loading={(legacyState.loading || scorecardLoad.loading) && fw === null}
            error={
              legacyState.error && !fw ? (
                <div className="flex flex-wrap items-center gap-2">
                  <ErrorNotice
                    code={legacyState.error}
                    surface="page"
                    capability="controls.framework_coverage"
                    analytics={analytics}
                  />
                  <Button onClick={legacyState.reload}>Retry</Button>
                </div>
              ) : null
            }
            empty={
              !legacyState.loading && !scorecardLoad.loading && (fw?.controls.length ?? 0) === 0
            }
            emptyText={`No control mappings are configured for ${FRAMEWORK_LABELS[selected]} yet.`}
          />
          {(fw?.controls ?? []).map((ctrl) => (
            <tr key={ctrl.control_id}>
              <DataCell label="Control" className={TD}>
                <div className="font-mono text-xs font-medium text-ink">
                  {ctrl.control_id}
                  {ctrl.desk_control_id ? (
                    <span className="text-muted"> &middot; desk {ctrl.desk_control_id}</span>
                  ) : null}
                </div>
                <div className="text-xs text-muted">
                  <Text value={ctrl.control_title} />
                </div>
              </DataCell>
              <DataCell label="Rules" className={TD + ' font-mono text-xs text-muted'}>
                {ctrl.rule_prefixes.join(', ') || 'Catalog default'}
              </DataCell>
              <DataCell label="Findings" className={TD + ' font-mono text-xs'}>
                {ctrl.open_findings} open
                {ctrl.accepted_risk_findings > 0 ? (
                  <> &middot; {ctrl.accepted_risk_findings} accepted</>
                ) : null}
              </DataCell>
              <DataCell label="Status" className={TD}>
                <StatusPill tone={controlStatusTone(ctrl.status)} dot>
                  {controlStatusLabel(ctrl.status)}
                </StatusPill>
              </DataCell>
            </tr>
          ))}
        </tbody>
      </TableFrame>

      <div className="flex flex-col gap-3 border-t border-line pt-4">
        <div className="parity-panel-head">
          <div>
            <h3 className="text-sm font-semibold text-ink">Remediation &amp; retest SLA rules</h3>
            <p className="text-xs text-muted">
              {slaUsingDefaults
                ? 'Showing enterprise baseline SLA targets (global defaults).'
                : `Active SLA policy as of ${formatTime(slaLoad.data?.items[0]?.updated_at ?? null) || 'current'}.`}
            </p>
          </div>
          {isAdmin ? (
            <Button
              onClick={() => {
                slaAction.reset();
                setSlaOpen(true);
              }}
            >
              <PencilSimple size={15} aria-hidden="true" />
              Edit SLA rule
            </Button>
          ) : null}
        </div>
        <TableFrame label="Compliance SLA rules">
          <thead>
            <tr>
              <th scope="col" className={TH}>
                Severity
              </th>
              <th scope="col" className={TH}>
                Scope
              </th>
              <th scope="col" className={TH}>
                Remediate within
              </th>
              <th scope="col" className={TH}>
                Retest within
              </th>
              <th scope="col" className={TH}>
                Escalation threshold
              </th>
            </tr>
          </thead>
          <tbody>
            {slaRules.map((rule, idx) => (
              <tr key={`${rule.framework ?? 'global'}-${rule.severity}-${idx}`}>
                <DataCell label="Severity" className={TD}>
                  <Mark value={rule.severity} />
                </DataCell>
                <DataCell label="Scope" className={TD + ' font-mono text-xs text-muted'}>
                  {rule.framework ? FRAMEWORK_LABELS[rule.framework] : 'All frameworks'}
                </DataCell>
                <DataCell label="Remediate" className={TD + ' font-mono text-xs'}>
                  {rule.remediate_within_hours} h ({Math.round(rule.remediate_within_hours / 24)} d)
                </DataCell>
                <DataCell label="Retest" className={TD + ' font-mono text-xs'}>
                  {rule.retest_within_hours} h
                </DataCell>
                <DataCell label="Escalate" className={TD + ' font-mono text-xs'}>
                  {rule.escalate_at_pct}% elapsed
                </DataCell>
              </tr>
            ))}
          </tbody>
        </TableFrame>
      </div>

      <Dialog
        open={dialogOpen}
        title={`Add ${FRAMEWORK_LABELS[selected]} rule mapping`}
        onClose={closeMappingDialog}
      >
        <form className="flex flex-col gap-3" onSubmit={saveMapping}>
          <Field label="Control ID" htmlFor={cId} hint="e.g. CC6.1, A.8.24, or CNSA-KEM">
            <input
              id={cId}
              className={INPUT + ' ph-no-capture'}
              required
              maxLength={40}
              pattern="[A-Za-z0-9._\-]{1,40}"
              value={mControlId}
              onChange={(e) => setMControlId(e.target.value)}
            />
          </Field>
          <Field label="Control title" htmlFor={tId}>
            <input
              id={tId}
              className={INPUT + ' ph-no-capture'}
              required
              maxLength={200}
              value={mTitle}
              onChange={(e) => setMTitle(e.target.value)}
            />
          </Field>
          <Field label="Rule prefix" htmlFor={rId} hint="e.g. panoptes:supabase-, pqc:, or cspm:">
            <input
              id={rId}
              className={INPUT + ' ph-no-capture'}
              required
              maxLength={300}
              pattern="[A-Za-z0-9._:\/@+#~=\-]{1,300}"
              value={mRulePrefix}
              onChange={(e) => setMRulePrefix(e.target.value)}
            />
          </Field>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="Desk control ID (optional)" htmlFor={dId}>
              <input
                id={dId}
                className={INPUT + ' ph-no-capture'}
                placeholder="e.g. AC-2"
                maxLength={40}
                pattern="[A-Z0-9.\-]{1,40}"
                value={mDeskId}
                onChange={(e) => setMDeskId(e.target.value)}
              />
            </Field>
            <Field label="Finding source (optional)" htmlFor={sId}>
              <select
                id={sId}
                className={INPUT}
                value={mSource}
                onChange={(e) => setMSource(e.target.value)}
              >
                <option value="">Any source</option>
                {FINDING_SOURCES.map((src) => (
                  <option key={src} value={src}>
                    {label(src)}
                  </option>
                ))}
              </select>
            </Field>
          </div>
          <Field label="Notes (optional)" htmlFor={nId}>
            <input
              id={nId}
              className={INPUT + ' ph-no-capture'}
              maxLength={500}
              value={mNotes}
              onChange={(e) => setMNotes(e.target.value)}
            />
          </Field>
          {mappingError ? (
            <p role="alert" className="text-sm text-danger">
              {mappingError}
            </p>
          ) : null}
          {mappingAction.feedback}
          <div className="flex justify-end gap-2 pt-2">
            <Button disabled={mappingAction.busy} onClick={closeMappingDialog}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" busy={mappingAction.busy} busyLabel="Saving...">
              Save mapping
            </Button>
          </div>
        </form>
      </Dialog>

      <Dialog
        open={slaOpen}
        title={`Edit ${FRAMEWORK_LABELS[selected]} SLA rule`}
        onClose={() => {
          if (!slaAction.busy) setSlaOpen(false);
        }}
      >
        <form className="flex flex-col gap-3" onSubmit={saveSlaRule}>
          <Field label="Severity" htmlFor={slaSevId}>
            <select
              id={slaSevId}
              className={INPUT}
              value={slaSeverity}
              onChange={(e) => setSlaSeverity(e.target.value as (typeof SEVERITIES)[number])}
            >
              {SEVERITIES.map((sev) => (
                <option key={sev} value={sev}>
                  {label(sev)}
                </option>
              ))}
            </select>
          </Field>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <Field label="Remediate (hours)" htmlFor={slaRemId} hint="1 to 8760">
              <input
                id={slaRemId}
                className={INPUT}
                type="number"
                min={1}
                max={8760}
                required
                value={slaRemediateHours}
                onChange={(e) => setSlaRemediateHours(e.target.value)}
              />
            </Field>
            <Field label="Retest (hours)" htmlFor={slaRetestId} hint="1 to 2160">
              <input
                id={slaRetestId}
                className={INPUT}
                type="number"
                min={1}
                max={2160}
                required
                value={slaRetestHours}
                onChange={(e) => setSlaRetestHours(e.target.value)}
              />
            </Field>
            <Field label="Escalate at (%)" htmlFor={slaEscId} hint="10 to 99">
              <input
                id={slaEscId}
                className={INPUT}
                type="number"
                min={10}
                max={99}
                required
                value={slaEscalatePct}
                onChange={(e) => setSlaEscalatePct(e.target.value)}
              />
            </Field>
          </div>
          {slaError ? (
            <p role="alert" className="text-sm text-danger">
              {slaError}
            </p>
          ) : null}
          {slaAction.feedback}
          <div className="flex justify-end gap-2 pt-2">
            <Button disabled={slaAction.busy} onClick={() => setSlaOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" busy={slaAction.busy} busyLabel="Saving...">
              Save SLA rule
            </Button>
          </div>
        </form>
      </Dialog>
    </section>
  );
}

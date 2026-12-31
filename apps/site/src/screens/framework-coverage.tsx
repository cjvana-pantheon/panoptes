// 7-Framework Automated Check Coverage, SLA Rules, Operational Drills, and SHA-256
// Evidence Export panel (controls.framework_coverage, controls.mapping_set,
// controls.drills_list, controls.drills_record, compliance.scorecard_get,
// compliance.sla_list/set, compliance.evidence_export).
// Embedded on the Control evidence (/controls) screen.
import { ArrowClockwise, DownloadSimple, PencilSimple, Plus } from '@phosphor-icons/react';
import {
  COMPLIANCE_FRAMEWORKS,
  CONTROL_DRILL_KINDS,
  CONTROL_DRILL_OUTCOMES,
  REFERENCE_PATTERN,
  type ComplianceFramework,
  type ControlDrillKind,
  type ControlDrillOutcome,
} from '@panoptes/core';
import { type FormEvent, type ReactNode, useId, useState } from 'react';
import { z } from 'zod';
import type { ApiClient } from '../api.js';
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
  Link,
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
  controlDrillsListSchema,
  isCapabilityNotWired,
  sha256Hex,
} from './parity-v2-api.js';
import './parity.css';
import './parity-v2.css';

export const NOT_AUDIT_ATTESTATION_HEADING = 'Automated Check Coverage (Not an Audit Attestation)';
export const NOT_AUDIT_ATTESTATION_FALLBACK =
  'Automated check coverage summarizes recorded Panoptes findings, posture checks, PQC scans, SBOM snapshots, detection rules, desk control references, and drill logs within the stated scope only. It is NOT an external audit attestation, SOC 2 report, or compliance certification.';

const DRILL_KIND_LABELS: Record<ControlDrillKind, string> = {
  incident_response: 'Incident response',
  backup_restore: 'Backup restore',
  access_review: 'Access review',
  key_rotation: 'Key rotation',
  failover: 'Failover',
  tabletop: 'Tabletop exercise',
};

const DRILL_OUTCOME_LABELS: Record<ControlDrillOutcome, string> = {
  passed: 'Passed',
  issues_found: 'Issues found',
  scheduled: 'Scheduled',
};

function drillOutcomeTone(outcome: ControlDrillOutcome): Tone {
  if (outcome === 'passed') return 'go';
  if (outcome === 'issues_found') return 'warn';
  return 'neutral';
}

export const SEVEN_FRAMEWORKS: readonly [ComplianceFramework, string][] = COMPLIANCE_FRAMEWORKS.map(
  (id) => [id, FRAMEWORK_LABELS[id]]
);
const CONTROL_ID_PATTERN = /^[A-Za-z0-9._-]{1,40}$/;
const DESK_CONTROL_ID_PATTERN = /^[A-Z0-9.-]{1,40}$/;
const RULE_PREFIX_PATTERN = /^[A-Za-z0-9._:/@+#~=-]{1,300}$/;
const ISO_DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;
const REDACTED_SECRET_PATTERN =
  /panoptes_[A-Za-z0-9]{8}_[A-Za-z0-9]{32}|pansl_[A-Za-z0-9]{32}|sk-or-v1-[!-~]{11,247}|sk-ant-[A-Za-z0-9_-]{20,240}|sk-(?:proj-|svcacct-)[A-Za-z0-9_-]{20,240}|sk-[A-Za-z0-9_-]{32,240}|AIza[0-9A-Za-z_-]{30,60}|https:\/\/(?:[\w-]+\.)?discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks\/[^\s]+|https:\/\/hooks\.slack\.com\/services\/[^\s]+/i;

function isValidIsoDate(raw: string): boolean {
  if (!ISO_DATE_PATTERN.test(raw)) return false;
  const parsed = Date.parse(`${raw}T00:00:00Z`);
  if (!Number.isFinite(parsed)) return false;
  return new Date(parsed).toISOString().slice(0, 10) === raw;
}

function isCleanClientAuditText(value: string): boolean {
  return !value.includes('\0') && value.isWellFormed() && !REDACTED_SECRET_PATTERN.test(value);
}

export function validateDrillRecordInput(input: {
  controlId: string;
  availableControlIds: readonly string[];
  title: string;
  performedDate: string;
  nextDueDate: string;
  validThrough: string;
  evidenceRef: string;
  notes: string;
  todayUtc?: string;
}): string | null {
  const controlId = input.controlId.trim();
  const title = input.title.trim();
  if (!controlId || !title) {
    return 'Choose a control ID and enter a drill title.';
  }
  if (!CONTROL_ID_PATTERN.test(controlId)) {
    return 'Control ID must be 1 to 40 characters using letters, numbers, dots, underscores, or hyphens.';
  }
  if (input.availableControlIds.length === 0) {
    return 'Wait for framework controls to load before recording a drill.';
  }
  if (!input.availableControlIds.includes(controlId)) {
    return 'Choose a declared control for the selected framework.';
  }
  if (title.length > 200 || !isCleanClientAuditText(title)) {
    return 'Exercise title must be 1 to 200 valid characters without credentials or webhooks.';
  }
  const performedDate = input.performedDate.trim();
  if (performedDate && !isValidIsoDate(performedDate)) {
    return 'Performed date must be a valid YYYY-MM-DD UTC date.';
  }
  const effectivePerformedDate =
    performedDate || (input.todayUtc ?? new Date().toISOString().slice(0, 10));
  const nextDueDate = input.nextDueDate.trim();
  if (nextDueDate) {
    if (!isValidIsoDate(nextDueDate)) {
      return 'Next drill due date must be a valid YYYY-MM-DD UTC date.';
    }
    if (nextDueDate < effectivePerformedDate) {
      return 'Next drill due date must be on or after the drill date.';
    }
  }
  const validThrough = input.validThrough.trim();
  if (validThrough) {
    if (!isValidIsoDate(validThrough)) {
      return 'Valid through date must be a valid YYYY-MM-DD UTC date.';
    }
    if (validThrough < effectivePerformedDate) {
      return 'Valid through date must be on or after the drill date.';
    }
  }
  const evidenceRef = input.evidenceRef.trim();
  if (evidenceRef) {
    if (
      evidenceRef.length > 96 ||
      !REFERENCE_PATTERN.test(evidenceRef) ||
      !isCleanClientAuditText(evidenceRef)
    ) {
      return 'Evidence reference must start with a letter or number and use at most 96 characters (letters, numbers, spaces, ., _, /, #, or -).';
    }
  }
  const notes = input.notes.trim();
  if (notes && (notes.length > 1000 || !isCleanClientAuditText(notes))) {
    return 'Notes must be at most 1000 valid characters without credentials or webhooks.';
  }
  return null;
}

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
  empty_scope_warning: z.boolean().optional().default(false),
  scope_warnings: z.array(z.string()).optional().default([]),
  frameworks: z.array(
    z.object({
      framework: z.enum(COMPLIANCE_FRAMEWORKS),
      total_controls: z.int(),
      failing_controls: z.int(),
      passing_controls: z.int(),
      unverified_controls: z.int(),
      open_findings: z.int(),
      unique_evidence_count: z.int().optional().default(0),
      deduped_evidence_count: z.int().optional(),
      empty_scope_warning: z.boolean().optional().default(false),
      scope_warnings: z.array(z.string()).optional().default([]),
      controls: z.array(
        z.object({
          control_id: z.string(),
          control_title: outside,
          desk_control_id: z.string().nullable(),
          desk_approved_evidence: z.int(),
          evidence_count: z.int().optional().default(0),
          rule_prefixes: z.array(z.string()),
          open_findings: z.int(),
          accepted_risk_findings: z.int(),
          empty_scope_warning: z.boolean().optional().default(false),
          scope_warnings: z.array(z.string()).optional().default([]),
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

/** Computes automated check coverage % honestly; returns null when no controls have been evaluated. */
export function frameworkReadinessPct(
  fw:
    | (Partial<ComplianceScorecardFramework> &
        Pick<ComplianceScorecardFramework, 'passing_controls' | 'failing_controls'>)
    | null
): number | null {
  if (!fw) return null;
  const evaluated = fw.passing_controls + fw.failing_controls + (fw.warn_controls ?? 0);
  if (evaluated === 0) return null;
  if (fw.readiness_pct !== null && fw.readiness_pct !== undefined) {
    return Math.round(fw.readiness_pct);
  }
  return Math.round((fw.passing_controls / evaluated) * 100);
}

/** The tone of a framework card. A warning is never shown as a clean pass. */
export function frameworkCoverageTone(entry: ComplianceScorecardFramework | null): Tone {
  if (entry === null || frameworkReadinessPct(entry) === null) return 'neutral';
  if (entry.failing_controls > 0) return 'stop';
  return entry.warn_controls > 0 ? 'warn' : 'go';
}

/**
 * Saves the bundle that the server built and recorded, and returns its digest. A failed request
 * rejects before anything is saved, so the caller can never report it as an export.
 */
export async function exportEvidenceBundle(
  api: ApiClient,
  request: { framework: ComplianceFramework; format: 'markdown' | 'json'; service_id?: string },
  download: typeof downloadTextFile = downloadTextFile
): Promise<string> {
  const res = await api.call(
    PARITY_V2_CAPABILITIES.complianceEvidenceExport,
    request,
    complianceEvidenceExportResultSchema
  );
  const [ext, mime] =
    request.format === 'markdown' ? ['md', 'text/markdown'] : ['json', 'application/json'];
  const day = new Date().toISOString().slice(0, 10);
  download(
    res.filename ?? `panoptes-evidence-${request.framework}-${day}.${ext}`,
    res.content.text,
    mime
  );
  return res.digest_sha256;
}

/**
 * Builds a local coverage summary with a SHA-256 digest from a loaded scorecard. The server keeps no
 * receipt for it, so it says so and never stands in for a failed evidence export.
 */
export async function buildAuditEvidenceBundle(
  framework: ComplianceFramework,
  fw: ComplianceScorecardFramework | null,
  slaRules: readonly Omit<ComplianceSlaRuleItem, 'id'>[],
  format: 'markdown' | 'json',
  scopeLabel = 'Installation-wide'
): Promise<{ content: string; digest: string }> {
  const generatedAt = new Date().toISOString();
  const name = FRAMEWORK_LABELS[framework];
  const coverage = frameworkReadinessPct(fw);
  const content =
    format === 'json'
      ? JSON.stringify(
          {
            product: 'Panoptes',
            bundle: 'Automated Check Coverage Bundle (Not an Audit Attestation)',
            framework,
            framework_name: name,
            scope: scopeLabel,
            generated_at: generatedAt,
            recorded_on_server: false,
            boundary: NOT_AUDIT_ATTESTATION_FALLBACK,
            summary: fw
              ? {
                  total_controls: fw.total_controls,
                  passing_controls: fw.passing_controls,
                  warn_controls: fw.warn_controls,
                  failing_controls: fw.failing_controls,
                  unverified_controls: fw.unverified_controls,
                  open_findings: fw.open_findings,
                  sla_breaches: fw.sla_breaches,
                  sla_at_risk: fw.sla_at_risk,
                  unique_evidence_count: fw.unique_evidence_count,
                  deduped_evidence_count: fw.deduped_evidence_count,
                  empty_scope_warning: fw.empty_scope_warning,
                  scope_warnings: fw.scope_warnings,
                  automated_coverage_pct: coverage,
                  readiness_pct: coverage,
                }
              : { status: 'not_run' },
            sla_rules: slaRules,
            controls: (fw?.controls ?? []).map((c) => ({
              control_id: c.control_id,
              control_title: c.control_title.text,
              status: c.status,
              evidence_count: c.evidence_count,
              open_findings: c.open_findings,
              accepted_risk_findings: c.accepted_risk_findings,
              sla_breaches: c.sla_breaches,
              sla_at_risk: c.sla_at_risk,
              empty_scope_warning: c.empty_scope_warning,
              scope_warnings: c.scope_warnings,
              evidence_owner: c.evidence_owner?.text ?? null,
              last_reviewed_at: c.last_reviewed_at,
              earliest_expiry_at: c.earliest_expiry_at,
              drill_count: c.drill_count,
              rule_prefixes: c.rule_prefixes,
            })),
          },
          null,
          2
        )
      : [
          `# Panoptes Automated Check Coverage Bundle (Not an Audit Attestation): ${name}`,
          '',
          `- Generated (UTC): ${generatedAt}`,
          `- Framework: ${name} (${framework})`,
          `- Scope: ${scopeLabel}`,
          '- Record: Not recorded on the server. This copy has no export receipt.',
          `- Automated check coverage (not an audit attestation): ${coverage !== null ? `${coverage}%` : 'Not run'}`,
          `- Controls: ${fw ? `${fw.passing_controls} pass, ${fw.warn_controls} warn, ${fw.failing_controls} fail, ${fw.unverified_controls} not run (${fw.total_controls} total)` : 'No controls evaluated yet'}`,
          '',
          '## Control Status',
          '',
          ...(fw && fw.controls.length > 0
            ? fw.controls.map(
                (c) =>
                  `- **${c.control_id}** (${controlStatusLabel(c.status)}): ${c.control_title.text} -- ${c.open_findings} open findings, ${c.sla_breaches} SLA breaches, ${c.drill_count} drills`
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
          `> Boundary notice: ${NOT_AUDIT_ATTESTATION_FALLBACK}`,
          '',
        ].join('\n');
  const digest = await sha256Hex(content);
  return { content, digest };
}

export interface FrameworkCoveragePanelProps {
  serviceId?: string | null;
  serviceName?: string | null;
}

export function FrameworkCoveragePanel({
  serviceId = null,
  serviceName = null,
}: FrameworkCoveragePanelProps): ReactNode {
  const { api, account, analytics } = useApp();
  const isAdmin = account.role === 'admin';
  const [selected, setSelected] = useState<ComplianceFramework>('soc2');
  const [dialogOpen, setDialogOpen] = useState(false);
  const [slaOpen, setSlaOpen] = useState(false);
  const [drillOpen, setDrillOpen] = useState(false);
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

  // Drill record form
  const [dControlId, setDControlId] = useState('');
  const [dKind, setDKind] = useState<ControlDrillKind>('incident_response');
  const [dTitle, setDTitle] = useState('');
  const [dOutcome, setDOutcome] = useState<ControlDrillOutcome>('passed');
  const [dPerformedDate, setDPerformedDate] = useState(() => new Date().toISOString().slice(0, 10));
  const [dNextDueDate, setDNextDueDate] = useState('');
  const [dValidThrough, setDValidThrough] = useState('');
  const [dRef, setDRef] = useState('');
  const [dNotes, setDNotes] = useState('');
  const [drillError, setDrillError] = useState<string | null>(null);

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
  const drillCtrlId = useId();
  const drillKindId = useId();
  const drillTitleId = useId();
  const drillOutcomeId = useId();
  const drillPerformedId = useId();
  const drillNextDueId = useId();
  const drillExpiryId = useId();
  const drillRefId = useId();
  const drillNotesId = useId();

  const action = useAction();
  const mappingAction = useAction();
  const slaAction = useAction();
  const drillAction = useAction();

  const scopeKey = serviceId ?? 'all';
  const scopeParams = serviceId ? { service_id: serviceId } : {};

  // Prefer Wave 2 7-framework scorecard when wired; fall back cleanly to Wave 1 framework_coverage.
  const scorecardLoad = useLoad(
    () =>
      api.call(
        PARITY_V2_CAPABILITIES.complianceScorecardGet,
        scopeParams,
        complianceScorecardSchema
      ),
    `${account.id}:${scopeKey}`
  );
  const legacyState = useLoad(
    () =>
      api.call(
        'controls.framework_coverage',
        { framework: selected, ...scopeParams },
        legacyCoverageSchema
      ),
    `${selected}:${scopeKey}`
  );
  const slaLoad = useLoad(
    () => api.call(PARITY_V2_CAPABILITIES.complianceSlaList, {}, complianceSlaListSchema),
    account.id
  );
  const drillsLoad = useLoad(
    () =>
      api.call(
        PARITY_V2_CAPABILITIES.controlsDrillsList,
        { framework: selected, ...scopeParams, limit: 25 },
        controlDrillsListSchema
      ),
    `${selected}:${scopeKey}`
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
      sla_at_risk: 0,
      unique_evidence_count: legacyFw.unique_evidence_count,
      deduped_evidence_count: legacyFw.deduped_evidence_count ?? legacyFw.unique_evidence_count,
      readiness_pct: null,
      automated_coverage_pct: null,
      drills_recorded: 0,
      expiring_soon_evidence: 0,
      expired_evidence: 0,
      empty_scope_warning: legacyFw.empty_scope_warning,
      scope_warnings: legacyFw.scope_warnings,
      controls: legacyFw.controls.map((c) => ({
        ...c,
        sla_breaches: 0,
        sla_at_risk: 0,
        evidence_owner: null,
        last_reviewed_at: null,
        earliest_expiry_at: null,
        expiring_soon_count: 0,
        expired_evidence_count: 0,
        drill_count: 0,
        latest_drill: null,
      })),
    });
  }

  const fw = scorecardByFramework.get(selected) ?? null;
  const activeScopeWarnings = [
    ...new Set([
      ...(fw?.scope_warnings ?? []),
      ...((fw === null ? scorecardLoad.data?.scope_warnings : []) ?? []),
    ]),
  ];
  const hasEmptyScopeWarning =
    (fw?.empty_scope_warning ?? false) ||
    (fw === null && (scorecardLoad.data?.empty_scope_warning ?? false)) ||
    activeScopeWarnings.length > 0;
  const slaRules: readonly Omit<ComplianceSlaRuleItem, 'id'>[] =
    slaLoad.data && slaLoad.data.items.length > 0 ? slaLoad.data.items : DEFAULT_SLA_ROWS;
  const slaUsingDefaults = !slaLoad.data || isCapabilityNotWired(slaLoad.error);
  const clockPolicy = scorecardLoad.data?.clock_policy;
  const scopeSummary =
    scorecardLoad.data?.coverage_scope?.summary ??
    (serviceId && serviceName
      ? `Scoped to service ${serviceName}.`
      : 'Installation-wide across all active assets and workspaces.');
  const scopeLabel = serviceId && serviceName ? `Service: ${serviceName}` : 'Installation-wide';
  const drills = drillsLoad.data?.items ?? [];

  function openDrillDialog(): void {
    drillAction.reset();
    setDrillError(null);
    setDControlId(fw?.controls[0]?.control_id ?? '');
    setDrillOpen(true);
  }

  function saveDrillRecord(event: FormEvent): void {
    event.preventDefault();
    const control_id = dControlId.trim();
    const title = dTitle.trim();
    const performed_date = dPerformedDate.trim();
    const next_due_date = dNextDueDate.trim();
    const valid_through = dValidThrough.trim();
    const evidence_ref = dRef.trim();
    const notes = dNotes.trim();
    const validationError = validateDrillRecordInput({
      controlId: control_id,
      availableControlIds: (fw?.controls ?? []).map((c) => c.control_id),
      title,
      performedDate: performed_date,
      nextDueDate: next_due_date,
      validThrough: valid_through,
      evidenceRef: evidence_ref,
      notes,
    });
    if (validationError) {
      setDrillError(validationError);
      return;
    }
    setDrillError(null);
    drillAction.run(async () => {
      await api.call(
        PARITY_V2_CAPABILITIES.controlsDrillsRecord,
        {
          framework: selected,
          control_id,
          ...(serviceId ? { service_id: serviceId } : {}),
          drill_kind: dKind,
          title,
          outcome: dOutcome,
          ...(performed_date ? { performed_date } : {}),
          ...(next_due_date ? { next_due_date } : {}),
          ...(valid_through ? { valid_through } : {}),
          ...(evidence_ref ? { evidence_ref } : {}),
          ...(notes ? { notes } : {}),
        },
        z.object({ id: z.string() }).passthrough()
      );
      setDrillOpen(false);
      setDTitle('');
      setDRef('');
      setDNotes('');
      setDNextDueDate('');
      setDValidThrough('');
      setDrillError(null);
      drillsLoad.reload();
      scorecardLoad.reload();
      action.announce(`Recorded ${DRILL_KIND_LABELS[dKind]} drill for ${control_id}.`);
    });
  }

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
    if (control_title.length > 200 || !isCleanClientAuditText(control_title)) {
      setMappingError(
        'Control title must be 1 to 200 valid characters without credentials or webhooks.'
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
    const mappingNotes = mNotes.trim();
    if (mappingNotes && (mappingNotes.length > 500 || !isCleanClientAuditText(mappingNotes))) {
      setMappingError(
        'Notes must be at most 500 valid characters without credentials or webhooks.'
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
      const digest = await exportEvidenceBundle(api, {
        framework: selected,
        format,
        ...scopeParams,
      });
      setLastExportDigest(digest);
      return `Exported ${FRAMEWORK_LABELS[selected]} automated check coverage bundle (${format.toUpperCase()}, SHA-256 ${digest.slice(0, 12)}...).`;
    });
  }

  return (
    <section className="parity-panel" aria-label="Compliance framework coverage">
      <div className="parity-panel-head">
        <div>
          <h2>Framework coverage</h2>
          <p className="text-xs font-semibold text-ink">{NOT_AUDIT_ATTESTATION_HEADING}</p>
          <p className="text-xs text-muted">
            {scorecardLoad.data?.not_audit_attestation_notice ||
              scorecardLoad.data?.note ||
              legacyState.data?.note ||
              NOT_AUDIT_ATTESTATION_FALLBACK}
          </p>
          <p className="mt-1 text-xs font-medium text-ink">Scope: {scopeSummary}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            onClick={() => {
              scorecardLoad.reload();
              legacyState.reload();
              slaLoad.reload();
              drillsLoad.reload();
            }}
            busy={scorecardLoad.loading || legacyState.loading || drillsLoad.loading}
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

      <aside
        aria-label="Work deadline vs framework SLA policy"
        className="rounded-lg border border-line bg-page p-3 text-xs leading-5 text-muted"
      >
        <div className="grid gap-3 md:grid-cols-2">
          <div>
            <p className="font-semibold text-ink">
              Framework Remediation SLA (
              {clockPolicy?.framework_remediation_sla.critical_hours ?? 72}h critical; at risk after{' '}
              {clockPolicy?.escalate_at_pct ?? 80}% /{' '}
              {clockPolicy?.critical_at_risk_after_hours ?? 57.6}h)
            </p>
            <p>
              Defined by compliance SLA rules (measured from <code>first_seen_at</code>). Governs
              mapped framework SLA breach and at-risk counts in this scorecard. Fresh critical
              findings under {clockPolicy?.critical_at_risk_after_hours ?? 57.6}h old report 0 at
              risk.
            </p>
          </div>
          <div>
            <p className="font-semibold text-ink">
              Work Queue Deadline ({clockPolicy?.work_queue_deadline.critical_days ?? 7}d /{' '}
              {clockPolicy?.work_queue_deadline.critical_hours ?? 168}h critical; due=week next{' '}
              {clockPolicy?.work_queue_week_window_days ?? 7} days)
            </p>
            <p>
              Defined by operator workflow deadlines. Governs overdue and &ldquo;Next{' '}
              {clockPolicy?.work_queue_week_window_days ?? 7} days&rdquo; items in{' '}
              <Link to="/work" className="font-semibold text-accent hover:underline">
                Work queue
              </Link>
              . Brand-new critical tickets with a{' '}
              {clockPolicy?.work_queue_deadline.critical_days ?? 7}-day deadline all appear as due
              in {clockPolicy?.work_queue_week_window_days ?? 7} days while 0 have reached the{' '}
              {clockPolicy?.critical_at_risk_after_hours ?? 57.6}h framework SLA at-risk window.
            </p>
          </div>
        </div>
        {clockPolicy?.policy_divergence_warning && clockPolicy.policy_divergence_summary ? (
          <p className="mt-2 border-t border-line pt-2 text-xs font-medium text-accent">
            Policy divergence warning: {clockPolicy.policy_divergence_summary}
          </p>
        ) : null}
        {clockPolicy?.at_risk_vs_due_soon_note ? (
          <p className="mt-2 border-t border-line pt-2 text-xs text-muted">
            {clockPolicy.at_risk_vs_due_soon_note}
          </p>
        ) : null}
      </aside>

      {hasEmptyScopeWarning ? (
        <aside
          role="status"
          aria-label="Access-review scope warning"
          className="flex flex-wrap items-start justify-between gap-3 rounded-lg border border-line bg-page p-3 text-xs leading-5"
        >
          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <StatusPill tone="warn" dot>
                Scope warning
              </StatusPill>
              <strong className="text-ink">
                Access-review scope evaluates to 0 active in-scope subjects
              </strong>
            </div>
            <ul className="list-disc pl-5 text-muted">
              {activeScopeWarnings.map((warning) => (
                <li key={warning}>{warning}</li>
              ))}
            </ul>
          </div>
          <Link to="/governance" className="shrink-0 font-semibold text-accent hover:underline">
            Configure access review scope
          </Link>
        </aside>
      ) : null}

      {action.feedback}

      {lastExportDigest ? (
        <p className="break-all font-mono text-xs text-muted" role="status">
          Last automated check coverage bundle SHA-256: {lastExportDigest}
        </p>
      ) : null}

      <div className="v2-card-grid" role="group" aria-label="Compliance frameworks">
        {SEVEN_FRAMEWORKS.map(([id, name]) => {
          const entry = scorecardByFramework.get(id) ?? null;
          const pct = frameworkReadinessPct(entry);
          const statusTone = frameworkCoverageTone(entry);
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
                  {pct !== null ? `${pct}% covered` : 'Not run'}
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
                  ? `${entry.passing_controls} pass / ${entry.warn_controls} warn / ${entry.failing_controls} fail / ${entry.unverified_controls} not run`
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
              term: 'Warning',
              value: fw.warn_controls,
              tone: fw.warn_controls > 0 ? 'warn' : 'neutral',
            },
            {
              term: 'Failing',
              value: fw.failing_controls,
              tone: fw.failing_controls > 0 ? 'stop' : 'neutral',
            },
            { term: 'Not run', value: fw.unverified_controls },
            { term: 'Open findings', value: fw.open_findings },
            { term: 'Unique evidence', value: fw.unique_evidence_count },
            {
              term: 'SLA breaches',
              value: fw.sla_breaches ?? 0,
              tone: (fw.sla_breaches ?? 0) > 0 ? 'stop' : 'neutral',
            },
            {
              term: 'SLA at risk',
              value: fw.sla_at_risk ?? 0,
              tone: (fw.sla_at_risk ?? 0) > 0 ? 'warn' : 'neutral',
            },
            { term: 'Drills', value: fw.drills_recorded ?? 0 },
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
              Owner &amp; review
            </th>
            <th scope="col" className={TH}>
              Drills
            </th>
            <th scope="col" className={TH}>
              Status
            </th>
          </tr>
        </thead>
        <tbody className="ph-no-capture">
          <TableState
            columns={6}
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
                <div>
                  {ctrl.open_findings} open
                  {ctrl.sla_breaches > 0 ? (
                    <span className="text-danger"> &middot; {ctrl.sla_breaches} SLA breached</span>
                  ) : null}
                  {ctrl.sla_at_risk > 0 ? (
                    <span className="text-accent"> &middot; {ctrl.sla_at_risk} at risk</span>
                  ) : null}
                  {ctrl.accepted_risk_findings > 0 ? (
                    <> &middot; {ctrl.accepted_risk_findings} accepted</>
                  ) : null}
                </div>
                <div className="text-muted">{ctrl.evidence_count} mapped evidence</div>
              </DataCell>
              <DataCell label="Owner & review" className={TD + ' text-xs'}>
                <div className="text-ink">
                  {ctrl.evidence_owner ? <Text value={ctrl.evidence_owner} /> : 'Unassigned'}
                </div>
                <div className="text-muted">
                  {ctrl.last_reviewed_at
                    ? `Reviewed ${formatTime(ctrl.last_reviewed_at)}`
                    : 'Not reviewed'}
                </div>
                {ctrl.earliest_expiry_at ? (
                  <div
                    className={
                      ctrl.expired_evidence_count > 0
                        ? 'text-danger'
                        : ctrl.expiring_soon_count > 0
                          ? 'text-accent'
                          : 'text-muted'
                    }
                  >
                    {ctrl.expired_evidence_count > 0
                      ? 'Expired '
                      : ctrl.expiring_soon_count > 0
                        ? 'Expiring soon: '
                        : 'Expires '}
                    {formatTime(ctrl.earliest_expiry_at)}
                  </div>
                ) : null}
              </DataCell>
              <DataCell label="Drills" className={TD + ' text-xs'}>
                {ctrl.latest_drill ? (
                  <div>
                    <StatusPill tone={drillOutcomeTone(ctrl.latest_drill.outcome)}>
                      {DRILL_OUTCOME_LABELS[ctrl.latest_drill.outcome]}
                    </StatusPill>
                    <div className="mt-1 text-muted">
                      {ctrl.drill_count} recorded &middot;{' '}
                      {formatTime(ctrl.latest_drill.performed_at)}
                    </div>
                    {ctrl.latest_drill.next_due_at ? (
                      <div className="text-muted">
                        Next due {formatTime(ctrl.latest_drill.next_due_at)}
                      </div>
                    ) : null}
                  </div>
                ) : (
                  <span className="text-muted">None</span>
                )}
              </DataCell>
              <DataCell label="Status" className={TD}>
                <div className="flex flex-col items-start gap-1">
                  <StatusPill tone={controlStatusTone(ctrl.status)} dot>
                    {controlStatusLabel(ctrl.status)}
                  </StatusPill>
                  {ctrl.empty_scope_warning ? (
                    <span
                      className="text-xs text-accent"
                      title={ctrl.scope_warnings[0] ?? 'Access-review scope is empty'}
                    >
                      Empty access-review scope
                    </span>
                  ) : null}
                </div>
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
                  {rule.escalate_at_pct}% elapsed (
                  {Math.round(((rule.remediate_within_hours * rule.escalate_at_pct) / 100) * 100) /
                    100}
                  h)
                </DataCell>
              </tr>
            ))}
          </tbody>
        </TableFrame>
      </div>

      <div className="flex flex-col gap-3 border-t border-line pt-4">
        <div className="parity-panel-head">
          <div>
            <h3 className="text-sm font-semibold text-ink">Operational drills &amp; tabletops</h3>
            <p className="text-xs text-muted">
              Append-only drill records (incident response, backup restore, access review, key
              rotation, failover) for {FRAMEWORK_LABELS[selected]} ({scopeLabel}).
            </p>
          </div>
          {isAdmin ? (
            <Button onClick={openDrillDialog}>
              <Plus size={15} aria-hidden="true" />
              Record drill
            </Button>
          ) : null}
        </div>
        <TableFrame label="Operational control drills">
          <thead>
            <tr>
              <th scope="col" className={TH}>
                Control &amp; kind
              </th>
              <th scope="col" className={TH}>
                Exercise
              </th>
              <th scope="col" className={TH}>
                Owner
              </th>
              <th scope="col" className={TH}>
                Outcome
              </th>
              <th scope="col" className={TH}>
                Dates
              </th>
            </tr>
          </thead>
          <tbody className="ph-no-capture">
            <TableState
              columns={5}
              loading={drillsLoad.loading && drills.length === 0}
              error={
                drillsLoad.error && !isCapabilityNotWired(drillsLoad.error) ? (
                  <ErrorNotice
                    code={drillsLoad.error}
                    surface="page"
                    capability="controls.drills_list"
                    analytics={analytics}
                  />
                ) : null
              }
              empty={!drillsLoad.loading && drills.length === 0}
              emptyText={`No operational drills recorded for ${FRAMEWORK_LABELS[selected]} in this scope yet.`}
            />
            {drills.map((d) => (
              <tr key={d.id}>
                <DataCell label="Control" className={TD + ' text-xs'}>
                  <div className="font-mono font-medium text-ink">{d.control_id}</div>
                  <div className="text-muted">{DRILL_KIND_LABELS[d.drill_kind]}</div>
                </DataCell>
                <DataCell label="Exercise" className={TD + ' text-xs'}>
                  <div className="font-medium text-ink">
                    <Text value={d.title} />
                  </div>
                  {d.evidence_ref ? (
                    <div className="font-mono text-muted">
                      Ref: <Text value={d.evidence_ref} />
                    </div>
                  ) : null}
                </DataCell>
                <DataCell label="Owner" className={TD + ' text-xs text-muted'}>
                  {d.owner_name ? <Text value={d.owner_name} /> : 'Unassigned'}
                </DataCell>
                <DataCell label="Outcome" className={TD}>
                  <StatusPill tone={drillOutcomeTone(d.outcome)} dot>
                    {DRILL_OUTCOME_LABELS[d.outcome]}
                  </StatusPill>
                </DataCell>
                <DataCell label="Dates" className={TD + ' text-xs text-muted'}>
                  <div>Performed {formatTime(d.performed_at)}</div>
                  {d.reviewed_at ? <div>Reviewed {formatTime(d.reviewed_at)}</div> : null}
                  {d.next_due_at ? <div>Next due {formatTime(d.next_due_at)}</div> : null}
                  {d.expires_at ? (
                    <div
                      className={
                        d.expired ? 'text-danger' : d.expiring_soon ? 'text-accent' : undefined
                      }
                    >
                      {d.expired ? 'Expired ' : d.expiring_soon ? 'Expiring soon: ' : 'Expires '}
                      {formatTime(d.expires_at)}
                    </div>
                  ) : null}
                </DataCell>
              </tr>
            ))}
          </tbody>
        </TableFrame>
      </div>

      <Dialog
        open={drillOpen}
        title={`Record ${FRAMEWORK_LABELS[selected]} operational drill`}
        onClose={() => {
          if (!drillAction.busy) setDrillOpen(false);
        }}
      >
        <form className="flex flex-col gap-3" onSubmit={saveDrillRecord}>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="Control ID" htmlFor={drillCtrlId}>
              {fw && fw.controls.length > 0 ? (
                <select
                  id={drillCtrlId}
                  className={INPUT}
                  required
                  value={dControlId}
                  onChange={(e) => setDControlId(e.target.value)}
                >
                  {fw.controls.map((c) => (
                    <option key={c.control_id} value={c.control_id}>
                      {c.control_id} - {c.control_title.text}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  id={drillCtrlId}
                  className={INPUT + ' ph-no-capture'}
                  required
                  maxLength={40}
                  value={dControlId}
                  onChange={(e) => setDControlId(e.target.value)}
                />
              )}
            </Field>
            <Field label="Drill kind" htmlFor={drillKindId}>
              <select
                id={drillKindId}
                className={INPUT}
                value={dKind}
                onChange={(e) => setDKind(e.target.value as ControlDrillKind)}
              >
                {CONTROL_DRILL_KINDS.map((k) => (
                  <option key={k} value={k}>
                    {DRILL_KIND_LABELS[k]}
                  </option>
                ))}
              </select>
            </Field>
          </div>
          <Field label="Exercise title" htmlFor={drillTitleId}>
            <input
              id={drillTitleId}
              className={INPUT + ' ph-no-capture'}
              required
              maxLength={200}
              placeholder="e.g. Q4 Postgres restore drill"
              value={dTitle}
              onChange={(e) => setDTitle(e.target.value)}
            />
          </Field>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="Outcome" htmlFor={drillOutcomeId}>
              <select
                id={drillOutcomeId}
                className={INPUT}
                value={dOutcome}
                onChange={(e) => setDOutcome(e.target.value as ControlDrillOutcome)}
              >
                {CONTROL_DRILL_OUTCOMES.map((o) => (
                  <option key={o} value={o}>
                    {DRILL_OUTCOME_LABELS[o]}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Performed date (UTC)" htmlFor={drillPerformedId}>
              <input
                id={drillPerformedId}
                type="date"
                className={INPUT}
                value={dPerformedDate}
                onChange={(e) => setDPerformedDate(e.target.value)}
              />
            </Field>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="Next drill due (UTC, optional)" htmlFor={drillNextDueId}>
              <input
                id={drillNextDueId}
                type="date"
                min={dPerformedDate || undefined}
                className={INPUT}
                value={dNextDueDate}
                onChange={(e) => setDNextDueDate(e.target.value)}
              />
            </Field>
            <Field label="Valid through (UTC, optional)" htmlFor={drillExpiryId}>
              <input
                id={drillExpiryId}
                type="date"
                min={dPerformedDate || undefined}
                className={INPUT}
                value={dValidThrough}
                onChange={(e) => setDValidThrough(e.target.value)}
              />
            </Field>
          </div>
          <Field
            label="Evidence reference (optional)"
            htmlFor={drillRefId}
            hint="Short internal reference (letters, numbers, spaces, ., _, /, #, or -). No URLs."
          >
            <input
              id={drillRefId}
              className={INPUT + ' ph-no-capture'}
              maxLength={96}
              pattern="[A-Za-z0-9][A-Za-z0-9 ._\/#\-]{0,95}"
              placeholder="e.g. DRILL-2026-Q4"
              value={dRef}
              onChange={(e) => setDRef(e.target.value)}
            />
          </Field>
          <Field label="Notes (optional)" htmlFor={drillNotesId}>
            <textarea
              id={drillNotesId}
              className={INPUT + ' ph-no-capture py-2'}
              rows={2}
              maxLength={1000}
              value={dNotes}
              onChange={(e) => setDNotes(e.target.value)}
            />
          </Field>
          {drillError ? (
            <p role="alert" className="text-sm text-danger">
              {drillError}
            </p>
          ) : null}
          {drillAction.feedback}
          <div className="flex justify-end gap-2 pt-2">
            <Button disabled={drillAction.busy} onClick={() => setDrillOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" busy={drillAction.busy} busyLabel="Saving...">
              Save drill
            </Button>
          </div>
        </form>
      </Dialog>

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

// Honest Coverage Scorecard, Pure-ASCII Markdown Report, SARIF 2.1.0 Export,
// and Panoptes PTaaS (/pentests) Intake Bridge.
//
// Strictly defensive and honest: every `open` and `blocked` check is reported
// explicitly in the "Not Checked & Blocked Coverage" section. Zero silent
// omissions.

import { createHash } from 'node:crypto';
import { sortChecksDeterministically } from './planner.js';
import { parsePathPrefixPattern } from './scope.js';
import {
  CHECK_CLASSES,
  CHECK_CLASS_IDS,
  FINDING_SEVERITIES,
  SURFACE_KINDS,
  type CheckClassId,
  type CheckStatus,
  type DogfoodEngagement,
  type DogfoodFinding,
  type FindingSeverity,
  type Priority,
  type SurfaceEntry,
  type SurfaceKind,
} from './types.js';

export const DOGFOOD_SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
export const DOGFOOD_SARIF_VERSION = '2.1.0' as const;
export const DOGFOOD_TOOL_NAME = 'Panoptes Dogfood';
export const DOGFOOD_TOOL_VERSION = '1.0.0';
export const DOGFOOD_TOOL_INFO_URI = 'https://github.com/eventools-io/panoptes';

export interface StatusCounts {
  open: number;
  pass: number;
  finding: number;
  blocked: number;
  na: number;
}

export interface SurfaceKindCoverage extends StatusCounts {
  surfaces: number;
  total: number;
  completionPct: number;
}

export interface CheckClassCoverage extends StatusCounts {
  total: number;
  requiresTwoPrincipals: boolean;
}

export interface NotCheckedItem {
  readonly checkId: string;
  readonly surfaceId: string;
  readonly surfaceIdentifier: string;
  readonly surfaceKind: SurfaceKind;
  readonly checkClass: CheckClassId;
  readonly status: 'open' | 'blocked';
  readonly priority: Priority;
  readonly riskScore: number;
  readonly reason: string;
}

export interface CoverageSummary {
  readonly totalSurfaces: number;
  readonly totalChecks: number;
  readonly byStatus: StatusCounts;
  readonly closedChecks: number;
  readonly verifiedChecks: number;
  readonly unclosedChecks: number;
  readonly completionPct: number;
  readonly verifiedPct: number;
  readonly bySurfaceKind: Record<SurfaceKind, SurfaceKindCoverage>;
  readonly byCheckClass: Record<CheckClassId, CheckClassCoverage>;
  readonly findingsBySeverity: Record<FindingSeverity, number> & {
    total: number;
    confirmed: number;
    likely: number;
    rechecked: number;
  };
  readonly scopeRules: number;
  readonly scopeRefusalCount: number;
  readonly principalsCount: number;
  readonly evidenceCount: number;
  readonly notCheckedItems: NotCheckedItem[];
}

function emptyStatusCounts(): StatusCounts {
  return { open: 0, pass: 0, finding: 0, blocked: 0, na: 0 };
}

function roundPct(numerator: number, denominator: number): number {
  if (denominator <= 0) return 0;
  return Math.round((numerator / denominator) * 1000) / 10;
}

export function computeCoverageSummary(engagement: DogfoodEngagement): CoverageSummary {
  const byStatus = emptyStatusCounts();
  const surfaceById = new Map(engagement.surfaces.map((s) => [s.id, s]));

  const bySurfaceKind = {} as Record<SurfaceKind, SurfaceKindCoverage>;
  for (const kind of SURFACE_KINDS) {
    bySurfaceKind[kind] = { ...emptyStatusCounts(), surfaces: 0, total: 0, completionPct: 0 };
  }
  for (const surface of engagement.surfaces) {
    bySurfaceKind[surface.kind].surfaces += 1;
  }

  const byCheckClass = {} as Record<CheckClassId, CheckClassCoverage>;
  for (const cls of CHECK_CLASS_IDS) {
    byCheckClass[cls] = {
      ...emptyStatusCounts(),
      total: 0,
      requiresTwoPrincipals: CHECK_CLASSES[cls].requiresTwoPrincipals,
    };
  }

  const notCheckedItems: NotCheckedItem[] = [];
  const sortedChecks = sortChecksDeterministically(engagement.checks);

  for (const check of sortedChecks) {
    byStatus[check.status] += 1;

    const clsBucket = byCheckClass[check.checkClass];
    clsBucket[check.status] += 1;
    clsBucket.total += 1;

    const surface = surfaceById.get(check.surfaceId);
    if (surface !== undefined) {
      const kindBucket = bySurfaceKind[surface.kind];
      kindBucket[check.status] += 1;
      kindBucket.total += 1;
    }

    if (check.status === 'open' || check.status === 'blocked') {
      notCheckedItems.push({
        checkId: check.id,
        surfaceId: check.surfaceId,
        surfaceIdentifier: surface?.identifier ?? check.surfaceId,
        surfaceKind: surface?.kind ?? 'http',
        checkClass: check.checkClass,
        status: check.status,
        priority: check.priority,
        riskScore: check.riskScore,
        reason:
          check.status === 'blocked'
            ? (check.unblockReason ?? 'Blocked (unblock reason missing)')
            : 'Not yet verified (open in review plan)',
      });
    }
  }

  for (const kind of SURFACE_KINDS) {
    const bucket = bySurfaceKind[kind];
    const closed = bucket.pass + bucket.finding + bucket.na;
    bucket.completionPct = roundPct(closed, bucket.total);
  }

  const totalChecks = engagement.checks.length;
  const closedChecks = byStatus.pass + byStatus.finding + byStatus.na;
  const verifiedChecks = byStatus.pass + byStatus.finding;
  const unclosedChecks = byStatus.open + byStatus.blocked;
  const applicableChecks = totalChecks - byStatus.na;

  const findingsBySeverity: CoverageSummary['findingsBySeverity'] = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    total: engagement.findings.length,
    confirmed: 0,
    likely: 0,
    rechecked: 0,
  };
  for (const finding of engagement.findings) {
    findingsBySeverity[finding.severity] += 1;
    if (finding.confidence === 'confirmed') findingsBySeverity.confirmed += 1;
    else findingsBySeverity.likely += 1;
    if (finding.rechecked) findingsBySeverity.rechecked += 1;
  }

  const scopeRefusalCount = engagement.scopeRefusals.reduce((acc, r) => acc + r.count, 0);

  return {
    totalSurfaces: engagement.surfaces.length,
    totalChecks,
    byStatus,
    closedChecks,
    verifiedChecks,
    unclosedChecks,
    completionPct: roundPct(closedChecks, totalChecks),
    verifiedPct: roundPct(verifiedChecks, applicableChecks),
    bySurfaceKind,
    byCheckClass,
    findingsBySeverity,
    scopeRules: engagement.scope.length,
    scopeRefusalCount,
    principalsCount: engagement.principals.length,
    evidenceCount: engagement.evidence.length,
    notCheckedItems,
  };
}

function escapeMdCell(raw: string): string {
  return raw
    .replace(/[^\x20-\x7E]/g, ' ')
    .replaceAll('|', '\\|')
    .replace(/\s+/g, ' ')
    .trim();
}

function severityRank(severity: FindingSeverity): number {
  switch (severity) {
    case 'critical':
      return 4;
    case 'high':
      return 3;
    case 'medium':
      return 2;
    case 'low':
      return 1;
    case 'info':
      return 0;
  }
}

function sortFindingsDeterministically(findings: readonly DogfoodFinding[]): DogfoodFinding[] {
  return [...findings].sort((a, b) => {
    const rankDiff = severityRank(b.severity) - severityRank(a.severity);
    if (rankDiff !== 0) return rankDiff;
    if (a.checkClass !== b.checkClass) return a.checkClass.localeCompare(b.checkClass);
    return a.id.localeCompare(b.id);
  });
}

export function generateDogfoodReportMarkdown(
  engagement: DogfoodEngagement,
  generatedAt: string = new Date().toISOString()
): string {
  const summary = computeCoverageSummary(engagement);
  const surfaceById = new Map(engagement.surfaces.map((s) => [s.id, s]));
  const evidenceById = new Map(engagement.evidence.map((e) => [e.id, e]));
  const lines: string[] = [];

  lines.push('# Panoptes Defensive Dogfood Assessment Report');
  lines.push('');
  lines.push('| Field | Value |');
  lines.push('| --- | --- |');
  lines.push(`| Engagement ID | \`${escapeMdCell(engagement.id)}\` |`);
  lines.push(`| Name | ${escapeMdCell(engagement.name)} |`);
  lines.push(`| Mode | \`${engagement.mode}\` |`);
  lines.push(`| Environment | \`${engagement.environment}\` |`);
  if (engagement.repository) {
    lines.push(`| Repository | \`${escapeMdCell(engagement.repository)}\` |`);
  }
  if (engagement.branch) {
    lines.push(`| Branch | \`${escapeMdCell(engagement.branch)}\` |`);
  }
  if (engagement.commitSha) {
    lines.push(`| Commit | \`${engagement.commitSha}\` |`);
  }
  lines.push(`| Write Guard Acknowledged | \`${String(engagement.writeGuardAcknowledged)}\` |`);
  lines.push(
    `| Scope Rules / Refusals | ${summary.scopeRules} rules / ${summary.scopeRefusalCount} refusals |`
  );
  lines.push(`| Registered Principals | ${summary.principalsCount} (metadata only) |`);
  lines.push(`| Generated At | \`${generatedAt}\` |`);
  lines.push('');

  lines.push('## Executive Summary & Coverage Scorecard');
  lines.push('');
  lines.push(
    '> Strictly defensive internal review record. Open and blocked checks represent unverified attack surface and are never counted as passing checks.'
  );
  lines.push('');
  lines.push('| Metric | Count |');
  lines.push('| --- | --- |');
  lines.push(`| Mapped Surfaces | ${summary.totalSurfaces} |`);
  lines.push(`| Total Planned Checks | ${summary.totalChecks} |`);
  lines.push(`| Pass | ${summary.byStatus.pass} |`);
  lines.push(`| Finding | ${summary.byStatus.finding} |`);
  lines.push(`| Not Applicable (N/A) | ${summary.byStatus.na} |`);
  lines.push(`| Blocked | ${summary.byStatus.blocked} |`);
  lines.push(`| Open (Not Checked) | ${summary.byStatus.open} |`);
  lines.push(`| Unclosed Total (Open + Blocked) | ${summary.unclosedChecks} |`);
  lines.push(`| Ledger Completion | ${summary.completionPct}% |`);
  lines.push(`| Applicable Verified Rate | ${summary.verifiedPct}% |`);
  lines.push(
    `| Findings (Critical / High / Medium / Low / Info) | ${summary.findingsBySeverity.critical} / ${summary.findingsBySeverity.high} / ${summary.findingsBySeverity.medium} / ${summary.findingsBySeverity.low} / ${summary.findingsBySeverity.info} (total ${summary.findingsBySeverity.total}) |`
  );
  lines.push('');

  lines.push('### Coverage by Surface Kind');
  lines.push('');
  lines.push(
    '| Surface Kind | Surfaces | Checks | Pass | Finding | N/A | Blocked | Open | Completion |'
  );
  lines.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- |');
  let printedKindRow = false;
  for (const kind of SURFACE_KINDS) {
    const b = summary.bySurfaceKind[kind];
    if (b.surfaces === 0 && b.total === 0) continue;
    printedKindRow = true;
    lines.push(
      `| \`${kind}\` | ${b.surfaces} | ${b.total} | ${b.pass} | ${b.finding} | ${b.na} | ${b.blocked} | ${b.open} | ${b.completionPct}% |`
    );
  }
  if (!printedKindRow) {
    lines.push('| (none) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0% |');
  }
  lines.push('');

  lines.push('### Coverage by Check Class');
  lines.push('');
  lines.push('| Check Class | Dual Principal | Total | Pass | Finding | N/A | Blocked | Open |');
  lines.push('| --- | --- | --- | --- | --- | --- | --- | --- |');
  let printedClassRow = false;
  for (const cls of CHECK_CLASS_IDS) {
    const b = summary.byCheckClass[cls];
    if (b.total === 0) continue;
    printedClassRow = true;
    lines.push(
      `| \`${cls}\` | ${b.requiresTwoPrincipals ? 'required' : 'no'} | ${b.total} | ${b.pass} | ${b.finding} | ${b.na} | ${b.blocked} | ${b.open} |`
    );
  }
  if (!printedClassRow) {
    lines.push('| (none) | - | 0 | 0 | 0 | 0 | 0 | 0 |');
  }
  lines.push('');

  lines.push('## Findings');
  lines.push('');
  const sortedFindings = sortFindingsDeterministically(engagement.findings);
  if (sortedFindings.length === 0) {
    lines.push('No findings recorded.');
    if (summary.unclosedChecks > 0) {
      lines.push('');
      lines.push(
        `Note: ${summary.unclosedChecks} planned check(s) remain open or blocked. Zero recorded findings does not imply complete security coverage.`
      );
    }
    lines.push('');
  } else {
    for (const severity of FINDING_SEVERITIES) {
      const group = sortedFindings.filter((f) => f.severity === severity);
      if (group.length === 0) continue;
      lines.push(`### ${severity.toUpperCase()} (${group.length})`);
      lines.push('');
      for (const f of group) {
        const surface = surfaceById.get(f.surfaceId);
        const location = f.filePath
          ? `${f.filePath}${f.line !== undefined ? `:${f.line}` : ''}`
          : (surface?.identifier ?? f.surfaceId);
        const evLabels = f.evidenceIds.map((id) => {
          const ev = evidenceById.get(id);
          return ev ? `\`${id}\` (${escapeMdCell(ev.title)})` : `\`${id}\``;
        });
        lines.push(`#### ${escapeMdCell(f.title)} (\`${escapeMdCell(f.id)}\`)`);
        lines.push('');
        lines.push(
          `- **Severity:** \`${f.severity}\` | **Confidence:** \`${f.confidence}\` | **Rechecked:** \`${String(f.rechecked)}\``
        );
        lines.push(
          `- **Surface:** \`${escapeMdCell(surface?.identifier ?? f.surfaceId)}\` (\`${surface?.kind ?? 'unknown'}\`, \`${escapeMdCell(f.surfaceId)}\`)`
        );
        lines.push(`- **Location:** \`${escapeMdCell(location)}\``);
        lines.push(
          `- **Check Class:** \`${f.checkClass}\` | **CWE:** \`${f.cwe}\` | **OWASP:** \`${escapeMdCell(f.owasp)}\``
        );
        lines.push(`- **Verification Evidence:** ${escapeMdCell(f.verificationSummary)}`);
        lines.push(`- **Linked Evidence IDs:** ${evLabels.join(', ')}`);
        lines.push(`- **Remediation:** ${escapeMdCell(f.remediation)}`);
        if (f.rechecked && f.recheckNote) {
          lines.push(
            `- **Recheck Note (${f.recheckedAt ?? 'recorded'}):** ${escapeMdCell(f.recheckNote)}`
          );
        }
        lines.push('');
      }
    }
  }

  lines.push('## Not Checked & Blocked Coverage');
  lines.push('');
  if (summary.notCheckedItems.length === 0) {
    lines.push('All planned checks have been closed (0 open, 0 blocked).');
    lines.push('');
  } else {
    lines.push(
      `${summary.notCheckedItems.length} check(s) remain unverified (${summary.byStatus.blocked} blocked, ${summary.byStatus.open} open):`
    );
    lines.push('');
    lines.push(
      '| Check ID | Priority | Risk | Surface | Kind | Check Class | Status | Reason / Unblock Action |'
    );
    lines.push('| --- | --- | --- | --- | --- | --- | --- | --- |');
    for (const item of summary.notCheckedItems) {
      lines.push(
        `| \`${escapeMdCell(item.checkId)}\` | \`${item.priority}\` | ${item.riskScore} | \`${escapeMdCell(item.surfaceIdentifier)}\` | \`${item.surfaceKind}\` | \`${item.checkClass}\` | \`${item.status}\` | ${escapeMdCell(item.reason)} |`
      );
    }
    lines.push('');
  }

  lines.push('## Surface Map & Per-Entry-Point Check Outcomes');
  lines.push('');
  if (engagement.surfaces.length === 0) {
    lines.push('No surfaces mapped.');
    lines.push('');
  } else {
    const checksBySurface = new Map<string, string[]>();
    for (const c of sortChecksDeterministically(engagement.checks)) {
      const list = checksBySurface.get(c.surfaceId) ?? [];
      list.push(`${c.checkClass}:${c.status}`);
      checksBySurface.set(c.surfaceId, list);
    }
    lines.push('| Surface ID | Kind | Identifier | Reach | Auth | Location | Check Outcomes |');
    lines.push('| --- | --- | --- | --- | --- | --- | --- |');
    for (const s of engagement.surfaces) {
      const loc = s.filePath
        ? `${s.filePath}${s.line !== undefined ? `:${s.line}` : ''}`
        : s.host
          ? `${s.host}${s.port !== undefined ? `:${s.port}` : ''}`
          : '-';
      const outcomes = (checksBySurface.get(s.id) ?? []).join(', ') || '(unplanned)';
      lines.push(
        `| \`${escapeMdCell(s.id)}\` | \`${s.kind}\` | \`${escapeMdCell(s.identifier)}\` | \`${s.reach}\` | \`${String(s.authDeclared)}\` | \`${escapeMdCell(loc)}\` | ${escapeMdCell(outcomes)} |`
      );
    }
    lines.push('');
  }

  lines.push('## Scope, Principals & Audit Trail');
  lines.push('');
  lines.push('### Registered Principals (Metadata Only)');
  lines.push('');
  if (engagement.principals.length === 0) {
    lines.push('No test principals registered.');
  } else {
    lines.push('| Name | Role | Tenant | Description |');
    lines.push('| --- | --- | --- | --- |');
    for (const p of engagement.principals) {
      lines.push(
        `| \`${escapeMdCell(p.name)}\` | \`${escapeMdCell(p.role)}\` | \`${escapeMdCell(p.tenant)}\` | ${escapeMdCell(p.description)} |`
      );
    }
  }
  lines.push('');

  lines.push('### Scope Refusals Log');
  lines.push('');
  if (engagement.scopeRefusals.length === 0) {
    lines.push('Zero out-of-scope refusals recorded.');
  } else {
    lines.push('| Timestamp | Source | Target | Count | Reason |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const r of engagement.scopeRefusals) {
      lines.push(
        `| \`${escapeMdCell(r.timestamp)}\` | \`${escapeMdCell(r.source)}\` | \`${escapeMdCell(r.target)}\` | ${r.count} | ${escapeMdCell(r.reason)} |`
      );
    }
  }
  lines.push('');

  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// SARIF 2.1.0 export (verified compatible with @panoptes/core readReportContainer
// and @panoptes/capabilities inspectDocument)
// ---------------------------------------------------------------------------

const SARIF_LEVEL_BY_SEVERITY: Readonly<Record<FindingSeverity, 'error' | 'warning' | 'note'>> =
  Object.freeze({
    critical: 'error',
    high: 'error',
    medium: 'warning',
    low: 'note',
    info: 'note',
  });

const SARIF_SCORE_BY_SEVERITY: Readonly<Record<FindingSeverity, string>> = Object.freeze({
  critical: '9.5',
  high: '8.0',
  medium: '5.5',
  low: '2.5',
  info: '0.0',
});

const MAX_SARIF_URI_LENGTH = 700;
const UNSAFE_SARIF_URI_CHAR_RE = /[\p{Cc}\p{Cf}<>%?#:\\]/gu;

function capSafeSarifUri(uri: string, maxLen = MAX_SARIF_URI_LENGTH): string {
  if (uri.length <= maxLen) return uri;
  const hash = createHash('sha256').update(uri, 'utf8').digest('hex').slice(0, 12);
  const suffix = `_${hash}`;
  const budget = Math.max(1, maxLen - suffix.length);
  let acc = '';
  for (const ch of uri) {
    if (acc.length + ch.length > budget) break;
    acc += ch;
  }
  const segments = acc
    .replace(/\/+$/, '')
    .split('/')
    .map((seg) => seg.trim())
    .filter((seg) => seg.length > 0 && seg !== '.' && seg !== '..');
  if (segments.length === 0) {
    return `surface${suffix}`;
  }
  const last = segments[segments.length - 1] ?? 'file';
  segments[segments.length - 1] = `${last}${suffix}`;
  const joined = segments.join('/');
  return joined.length <= maxLen ? joined : `surface${suffix}`;
}

function toSafeSarifUri(finding: DogfoodFinding, surface: SurfaceEntry | undefined): string {
  const raw = finding.filePath ?? surface?.filePath;
  if (raw !== undefined && raw.trim().length > 0) {
    let cleaned = raw.toWellFormed().trim().replaceAll('\\', '/');
    while (cleaned.startsWith('./') || cleaned.startsWith('/')) {
      cleaned = cleaned.replace(/^(?:\.\/|\/)/, '');
    }
    const safeSegments = cleaned
      .split('/')
      .map((seg) => seg.replace(UNSAFE_SARIF_URI_CHAR_RE, '_').trim())
      .filter((seg) => seg.length > 0 && seg !== '.' && seg !== '..');
    if (safeSegments.length > 0) {
      return capSafeSarifUri(safeSegments.join('/'));
    }
  }
  const kindSlug = (surface?.kind ?? 'surface').replace(/[^A-Za-z0-9._-]/g, '_');
  const idSlug = finding.surfaceId.replace(/[^A-Za-z0-9._-]/g, '_');
  return capSafeSarifUri(`surfaces/${kindSlug}/${idSlug}.surface`);
}

export interface SarifLog {
  $schema: string;
  version: typeof DOGFOOD_SARIF_VERSION;
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          name: string;
          shortDescription: { text: string };
          fullDescription: { text: string };
          help: { text: string };
          defaultConfiguration: { level: 'error' | 'warning' | 'note' };
          properties: {
            'security-severity': string;
            tags: string[];
            cwe: string;
            owasp: string;
          };
        }>;
      };
    };
    invocations: Array<{
      executionSuccessful: true;
      properties: {
        engagementId: string;
        engagementName: string;
        mode: string;
        environment: string;
        totalSurfaces: number;
        totalChecks: number;
        unclosedChecks: number;
        completionPct: number;
      };
    }>;
    results: Array<{
      ruleId: string;
      ruleIndex: number;
      level: 'error' | 'warning' | 'note';
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
          region: { startLine: number };
        };
      }>;
      partialFingerprints: {
        primaryLocationLineHash: string;
      };
      properties: {
        'security-severity': string;
        findingId: string;
        surfaceId: string;
        surfaceKind: string;
        surfaceIdentifier: string;
        checkClass: CheckClassId;
        severity: FindingSeverity;
        confidence: string;
        rechecked: boolean;
        cwe: string;
        owasp: string;
        evidenceIds: string[];
        remediation: string;
      };
    }>;
  }>;
}

export function dogfoodToSarif(engagement: DogfoodEngagement): SarifLog {
  const summary = computeCoverageSummary(engagement);
  const surfaceById = new Map(engagement.surfaces.map((s) => [s.id, s]));
  const sortedFindings = sortFindingsDeterministically(engagement.findings);

  const ruleIndexByClass = new Map<CheckClassId, number>();
  const rules: SarifLog['runs'][number]['tool']['driver']['rules'] = [];

  for (const finding of sortedFindings) {
    if (ruleIndexByClass.has(finding.checkClass)) continue;
    const def = CHECK_CLASSES[finding.checkClass];
    const idx = rules.length;
    ruleIndexByClass.set(finding.checkClass, idx);
    rules.push({
      id: `panoptes-dogfood-${finding.checkClass}`,
      name: def.title,
      shortDescription: { text: def.title },
      fullDescription: { text: def.description },
      help: { text: def.passCriteria },
      defaultConfiguration: { level: SARIF_LEVEL_BY_SEVERITY[finding.severity] },
      properties: {
        'security-severity': SARIF_SCORE_BY_SEVERITY[finding.severity],
        tags: ['security', 'panoptes-dogfood', def.cwe, def.owasp],
        cwe: def.cwe,
        owasp: def.owasp,
      },
    });
  }

  const results: SarifLog['runs'][number]['results'] = sortedFindings.map((finding) => {
    const surface = surfaceById.get(finding.surfaceId);
    const ruleId = `panoptes-dogfood-${finding.checkClass}`;
    const ruleIndex = ruleIndexByClass.get(finding.checkClass) ?? 0;
    const uri = toSafeSarifUri(finding, surface);
    const startLine = finding.line !== undefined && finding.line >= 1 ? finding.line : 1;
    const fingerprint = createHash('sha256')
      .update(JSON.stringify([engagement.id, finding.id, ruleId, uri, startLine]), 'utf8')
      .digest('hex');

    return {
      ruleId,
      ruleIndex,
      level: SARIF_LEVEL_BY_SEVERITY[finding.severity],
      message: {
        text: `${finding.title}\n\nVerification: ${finding.verificationSummary}\nRemediation: ${finding.remediation}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            region: { startLine },
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: fingerprint,
      },
      properties: {
        'security-severity': SARIF_SCORE_BY_SEVERITY[finding.severity],
        findingId: finding.id,
        surfaceId: finding.surfaceId,
        surfaceKind: surface?.kind ?? 'http',
        surfaceIdentifier: surface?.identifier ?? finding.surfaceId,
        checkClass: finding.checkClass,
        severity: finding.severity,
        confidence: finding.confidence,
        rechecked: finding.rechecked,
        cwe: finding.cwe,
        owasp: finding.owasp,
        evidenceIds: [...finding.evidenceIds],
        remediation: finding.remediation,
      },
    };
  });

  return {
    $schema: DOGFOOD_SARIF_SCHEMA,
    version: DOGFOOD_SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: DOGFOOD_TOOL_NAME,
            version: DOGFOOD_TOOL_VERSION,
            informationUri: DOGFOOD_TOOL_INFO_URI,
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            properties: {
              engagementId: engagement.id,
              engagementName: engagement.name,
              mode: engagement.mode,
              environment: engagement.environment,
              totalSurfaces: summary.totalSurfaces,
              totalChecks: summary.totalChecks,
              unclosedChecks: summary.unclosedChecks,
              completionPct: summary.completionPct,
            },
          },
        ],
        results,
      },
    ],
  };
}

// ---------------------------------------------------------------------------
// Panoptes PTaaS (/pentests) intake bridge
// ---------------------------------------------------------------------------

export type PtaasMethodology =
  | 'white_box'
  | 'gray_box'
  | 'black_box'
  | 'architecture_review'
  | 'cloud_audit'
  | 'llm_red_team_report';

export type PtaasEngagementStatus =
  'planned' | 'in_progress' | 'remediation' | 'retesting' | 'closed';

export type PtaasVerificationMode =
  'static_scan' | 'passive_probe' | 'posture_check' | 'manual_attestation';

function recommendedVerificationMode(checkClass: CheckClassId): PtaasVerificationMode {
  switch (checkClass) {
    case 'crypto-hndl':
    case 'proxy-parity':
      return 'passive_probe';
    case 'supply-chain':
    case 'secrets-hygiene':
    case 'injection-sink':
    case 'input-validation':
    case 'ssrf-egress':
    case 'mcp-agent-surface':
      return 'static_scan';
    case 'data-isolation':
    case 'audit-logging':
      return 'posture_check';
    case 'authn':
    case 'authz-object':
    case 'authz-role':
    case 'update-integrity':
    case 'rate-limiting':
      return 'manual_attestation';
  }
}

function sanitizeSafeTarget(raw: string, maxLen = 200): string {
  return raw
    .replace(/[^\x20-\x7E]/g, '')
    .trim()
    .slice(0, maxLen);
}

const INTAKE_PATH_ID_RE = /^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/;

function isValidIntakePathId(value: string): boolean {
  return (
    INTAKE_PATH_ID_RE.test(value) &&
    value.split('/').every((segment) => segment !== '.' && segment !== '..')
  );
}

function normalizeIntakePathId(raw: string | undefined, maxLen: number, fallback: string): string {
  if (raw === undefined) return fallback;
  let cleaned = raw
    .trim()
    .replaceAll('\\', '/')
    .replace(/^\/+|\/+$/g, '');
  if (cleaned.length === 0) return fallback;
  const segments = cleaned
    .split('/')
    .map((seg) => seg.replace(/[^A-Za-z0-9._-]/g, '-').trim())
    .filter((seg) => seg.length > 0 && seg !== '.' && seg !== '..');
  if (segments.length === 0) return fallback;
  cleaned = segments.join('/').slice(0, maxLen).replace(/\/+$/g, '');
  return cleaned.length > 0 && isValidIntakePathId(cleaned) ? cleaned : fallback;
}

function normalizeIntakeWorkspace(raw: string | undefined): string {
  if (raw === undefined) return '.';
  const trimmed = raw.trim().replaceAll('\\', '/');
  if (trimmed.length === 0 || trimmed === '.' || trimmed === './') return '.';
  const stripped = trimmed.replace(/^(?:\.\/)+/, '');
  return normalizeIntakePathId(stripped, 300, '.');
}

function normalizeIntakeBranch(raw: string | undefined): string {
  if (raw === undefined) return 'main';
  const base = normalizeIntakePathId(raw, 100, 'main');
  const segments = base
    .split('/')
    .map((seg) =>
      seg
        .replace(/^\.+/, '')
        .replace(/\.{2,}/g, '-')
        .replace(/\.lock$/i, '-lock')
        .replace(/\.+$/, '')
    )
    .filter((seg) => seg.length > 0 && seg !== '.' && seg !== '..');
  if (segments.length === 0) return 'main';
  const candidate = segments
    .join('/')
    .slice(0, 100)
    .replace(/[/.]+$/g, '');
  if (
    candidate.length > 0 &&
    isValidIntakePathId(candidate) &&
    /^[a-z0-9]/i.test(candidate) &&
    !candidate.includes('..') &&
    !candidate.endsWith('.') &&
    candidate.split('/').every((s) => !s.startsWith('.') && !s.endsWith('.lock'))
  ) {
    return candidate;
  }
  return 'main';
}

export interface PtaasDogfoodPayload {
  readonly schema: 'panoptes-ptaas-dogfood-v1';
  readonly generatedAt: string;
  readonly engagement_create: {
    readonly title: string;
    readonly vendor_or_team: string;
    readonly methodology: PtaasMethodology;
    readonly scope_summary: string;
    readonly target_repos: string[];
    readonly target_domains: string[];
    readonly status: PtaasEngagementStatus;
    readonly started_at: string | null;
    readonly ended_at: string | null;
  };
  readonly report_import_template: {
    readonly repository: string;
    readonly workspace: string;
    readonly branch: string;
    readonly commit_sha: string;
    readonly channel: string;
    readonly report: string;
  };
  readonly coverage: CoverageSummary;
  readonly findings: Array<{
    readonly id: string;
    readonly rule_id: string;
    readonly title: string;
    readonly severity: FindingSeverity;
    readonly confidence: string;
    readonly rechecked: boolean;
    readonly cwe: string;
    readonly owasp: string;
    readonly surface_id: string;
    readonly surface_kind: SurfaceKind;
    readonly surface_identifier: string;
    readonly location: { path: string; start_line: number };
    readonly verification_summary: string;
    readonly remediation: string;
    readonly evidence_ids: string[];
    readonly recommended_verification_mode: PtaasVerificationMode;
  }>;
  readonly not_checked_and_blocked: NotCheckedItem[];
}

export function dogfoodToPtaasPayload(
  engagement: DogfoodEngagement,
  generatedAt: string = new Date().toISOString()
): PtaasDogfoodPayload {
  const summary = computeCoverageSummary(engagement);
  const sarif = dogfoodToSarif(engagement);
  const surfaceById = new Map(engagement.surfaces.map((s) => [s.id, s]));

  const targetRepos: string[] = [];
  if (engagement.repository) {
    const cleanRepo = sanitizeSafeTarget(engagement.repository);
    if (cleanRepo.length > 0) targetRepos.push(cleanRepo);
  }

  const domainSet = new Set<string>();
  for (const s of engagement.scope) {
    if (s.kind === 'host') {
      const clean = sanitizeSafeTarget(s.pattern.replace(/^\*\./, ''));
      if (clean.length > 0) domainSet.add(clean.toLowerCase());
    } else if (s.kind === 'host-port') {
      const hostOnly = s.pattern.replace(/:\d+$/, '').replace(/^\*\./, '');
      const clean = sanitizeSafeTarget(hostOnly);
      if (clean.length > 0) domainSet.add(clean.toLowerCase());
    } else if (s.kind === 'path-prefix') {
      const parsed = parsePathPrefixPattern(s.pattern);
      if (parsed?.originHost !== undefined) {
        const clean = sanitizeSafeTarget(parsed.originHost.replace(/^\*\./, ''));
        if (clean.length > 0) domainSet.add(clean.toLowerCase());
      }
    }
  }
  const targetDomains = [...domainSet].sort().slice(0, 50);

  const methodology: PtaasMethodology =
    engagement.mode === 'authorized-design-review' ? 'architecture_review' : 'white_box';

  const status: PtaasEngagementStatus =
    engagement.findings.length > 0
      ? 'remediation'
      : summary.totalChecks > 0 && summary.unclosedChecks === 0
        ? 'closed'
        : 'in_progress';

  const scopeSummaryParts = [
    `Mode: ${engagement.mode}`,
    `Environment: ${engagement.environment}`,
    `Surfaces: ${summary.totalSurfaces}`,
    `Checks: ${summary.closedChecks}/${summary.totalChecks} closed (${summary.unclosedChecks} open/blocked)`,
    `Scope rules: ${summary.scopeRules}`,
  ];
  const scopeSummary = sanitizeSafeTarget(scopeSummaryParts.join('; '), 1000);

  const findings = sortFindingsDeterministically(engagement.findings).map((f) => {
    const surface = surfaceById.get(f.surfaceId);
    return {
      id: f.id,
      rule_id: `pentest:panoptes-dogfood-${f.checkClass}`,
      title: f.title,
      severity: f.severity,
      confidence: f.confidence,
      rechecked: f.rechecked,
      cwe: f.cwe,
      owasp: f.owasp,
      surface_id: f.surfaceId,
      surface_kind: surface?.kind ?? 'http',
      surface_identifier: surface?.identifier ?? f.surfaceId,
      location: {
        path: toSafeSarifUri(f, surface),
        start_line: f.line !== undefined && f.line >= 1 ? f.line : 1,
      },
      verification_summary: f.verificationSummary,
      remediation: f.remediation,
      evidence_ids: [...f.evidenceIds],
      recommended_verification_mode: recommendedVerificationMode(f.checkClass),
    };
  });

  const endedAt = status === 'closed' ? engagement.updatedAt : null;

  return {
    schema: 'panoptes-ptaas-dogfood-v1',
    generatedAt,
    engagement_create: {
      title: sanitizeSafeTarget(engagement.name).slice(0, 200) || 'Defensive Dogfood Assessment',
      vendor_or_team: 'Internal Security Dogfooding',
      methodology,
      scope_summary: scopeSummary || 'Internal defensive security dogfooding engagement.',
      target_repos: targetRepos.slice(0, 50),
      target_domains: targetDomains,
      status,
      started_at: engagement.createdAt,
      ended_at: endedAt,
    },
    report_import_template: {
      repository: normalizeIntakePathId(engagement.repository, 100, 'demo/app'),
      workspace: normalizeIntakeWorkspace(engagement.workspace),
      branch: normalizeIntakeBranch(engagement.branch),
      commit_sha:
        engagement.commitSha !== undefined &&
        /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(engagement.commitSha)
          ? engagement.commitSha.toLowerCase()
          : '0'.repeat(40),
      channel: 'panoptes-dogfood',
      report: JSON.stringify(sarif),
    },
    coverage: summary,
    findings,
    not_checked_and_blocked: summary.notCheckedItems,
  };
}

export function formatCoverageScorecardText(engagement: DogfoodEngagement): string {
  const summary = computeCoverageSummary(engagement);
  const lines = [
    `Panoptes Dogfood Coverage: ${engagement.name} (${engagement.id})`,
    `Mode: ${engagement.mode} | Environment: ${engagement.environment}`,
    `Surfaces: ${summary.totalSurfaces} | Planned checks: ${summary.totalChecks} | Completion: ${summary.completionPct}%`,
    `Statuses: pass=${summary.byStatus.pass} finding=${summary.byStatus.finding} na=${summary.byStatus.na} blocked=${summary.byStatus.blocked} open=${summary.byStatus.open}`,
    `Findings: total=${summary.findingsBySeverity.total} (critical=${summary.findingsBySeverity.critical} high=${summary.findingsBySeverity.high} medium=${summary.findingsBySeverity.medium} low=${summary.findingsBySeverity.low} info=${summary.findingsBySeverity.info})`,
    `Scope: ${summary.scopeRules} rule(s), ${summary.scopeRefusalCount} refusal(s) | Principals: ${summary.principalsCount} | Evidence: ${summary.evidenceCount}`,
  ];
  if (summary.unclosedChecks > 0) {
    lines.push(
      `Unclosed coverage: ${summary.unclosedChecks} check(s) remain open or blocked (never counted as pass).`
    );
  }
  return lines.join('\n');
}

export function formatCheckStatusSummary(status: CheckStatus): string {
  return status.toUpperCase();
}

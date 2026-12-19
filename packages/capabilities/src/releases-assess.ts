import { z } from 'zod';
import { SEVERITIES, type Severity } from '@panoptes/core';
import {
  type ReleaseDraft,
  type ReleaseRule,
  type releaseItem,
  type releaseReport,
} from '@panoptes/core/releases';
import type { TransactionSql } from '@panoptes/db';
import { reportKey } from './intake-document.js';

type Reports = z.output<typeof releaseReport>[];
type Item = z.output<typeof releaseItem>;
type Streams = Pick<ReleaseDraft, 'repository' | 'workspace' | 'streams'>;

export async function lockStreams(db: TransactionSql, rule: Streams, branch: string) {
  // Use the same per-series lock as intake.apply. Always acquire in a
  // consistent order when policies share one or more channels.
  const keys = rule.streams
    .map((s) => reportKey([rule.repository, rule.workspace, branch, s.channel, s.format]))
    .sort();
  for (const key of keys) await db`select pg_advisory_xact_lock(hashtextextended(${key}::text,0))`;
}

type ReportRow = {
  id: string | null;
  count: number | null;
  skipped: number | null;
  actual: number;
  matching: number;
};
export async function latestReports(
  db: TransactionSql,
  rule: Streams,
  branch: string,
  sha: string
): Promise<Reports> {
  const formats = rule.streams.map((s) => s.format);
  const channels = rule.streams.map((s) => s.channel);
  const rows = await db<ReportRow[]>`
    select r.id,r.count,r.skipped,t.actual,t.matching
    from unnest(${formats}::text[],${channels}::text[]) with ordinality as spec(format,channel,pos)
    left join lateral (
      select id,count,skipped from intake_reports
      where repository=${rule.repository} and workspace=${rule.workspace}
        and branch=${branch} and commit_sha=${sha}
        and format=spec.format and channel=spec.channel
      order by created_at desc,id desc limit 1
    ) r on true
    cross join lateral (
      select count(*)::int as actual,
        count(*) filter(where (e.finding_id is null)=(spec.format='cyclonedx'))::int as matching
      from intake_entries e where e.report_id=r.id
    ) t
    order by spec.pos`;
  return rows.map((row, index) => {
    const count = row.count ?? 0;
    const skipped = row.skipped ?? 0;
    const state = !row.id
      ? 'missing'
      : row.actual !== count || row.matching !== count
        ? 'inconsistent'
        : skipped > 0
          ? 'skipped'
          : count === 0 && formats[index] === 'cyclonedx'
            ? 'empty_inventory'
            : 'complete';
    return { id: row.id, state, count, skipped };
  });
}

const observation = z.object({
  report_id: z.guid(),
  finding_id: z.guid(),
  severity: z.enum(SEVERITIES),
  status: z.string(),
  resolved_at: z.date().nullable(),
  last_seen_at: z.date(),
  same_severity: z.boolean(),
  reviewed_severity: z.enum(SEVERITIES).nullable(),
  reason_present: z.boolean(),
  expires_at: z.date().nullable(),
  approval_matches: z.boolean(),
});
type Observation = z.output<typeof observation>;

function disposition(row: Observation, at: Date): Item['reason'] {
  const valid = row.resolved_at !== null && row.resolved_at <= at && row.same_severity;
  if (row.status === 'false_positive')
    return valid && row.reason_present && row.reviewed_severity === row.severity
      ? 'false_positive'
      : 'review_required';
  if (row.status === 'fixed' && valid && row.resolved_at && row.resolved_at >= row.last_seen_at)
    return 'fixed';
  if (row.status === 'accepted_risk') {
    if (row.expires_at && row.expires_at <= at) return 'expired';
    return valid && row.approval_matches && row.expires_at ? 'exception' : 'unverified';
  }
  return 'new';
}

const rank = (s: Severity | null) => (s === null ? -1 : SEVERITIES.indexOf(s));
function snapshot(
  active: Map<string, Observation>,
  prior: Map<string, Observation>,
  threshold: Severity,
  at: Date
) {
  const items: Item[] = [];
  let existing = 0;
  for (const [id, row] of active) {
    const before = prior.get(id);
    if (before) existing++;
    const reason = before
      ? 'existing'
      : rank(row.severity) < rank(threshold)
        ? 'below'
        : disposition(row, at);
    items.push({
      id,
      report_id: row.report_id,
      current: row.severity,
      prior: before?.severity ?? null,
      reason,
      blocks:
        reason === 'new' ||
        reason === 'expired' ||
        reason === 'unverified' ||
        reason === 'review_required',
      expires_at: row.expires_at?.toISOString() ?? null,
    });
  }
  for (const [id, row] of prior) {
    if (!active.has(id))
      items.push({
        id,
        report_id: row.report_id,
        current: null,
        prior: row.severity,
        reason: 'omitted',
        blocks: false,
        expires_at: null,
      });
  }
  items.sort(
    (a, b) =>
      Number(b.blocks) - Number(a.blocks) ||
      rank(b.current) - rank(a.current) ||
      a.id.localeCompare(b.id)
  );
  return {
    items,
    existing,
    introduced: active.size - existing,
    omitted: prior.size - existing,
    blocked: items.filter((i) => i.blocks).length,
  };
}

export async function assessRelease(
  db: TransactionSql,
  rule: ReleaseRule,
  sha: string,
  now: () => Date,
  lock: boolean
) {
  if (lock) await lockStreams(db, rule, rule.branch);
  const evidence = await latestReports(db, rule, rule.branch, sha);
  const targetIds = new Set<string>();
  const priorIds: string[] = [];
  // An incomplete stream cannot prove that a baseline item disappeared.
  for (const [i, stream] of rule.streams.entries()) {
    const report = evidence[i];
    if (report?.state === 'complete' && report.id && stream.format !== 'cyclonedx') {
      targetIds.add(report.id);
      priorIds.push(stream.baseline_id);
    }
  }
  const ids = [...priorIds, ...targetIds];
  const active = new Map<string, Observation>();
  const prior = new Map<string, Observation>();
  if (ids.length) {
    // One statement reads all current dispositions. Read immutable snapshot
    // severity from each receipt, never a newer severity on the live finding.
    const rows = await db`
      select e.report_id,e.finding_id,e.severity,f.status,f.resolved_at,f.last_seen_at,
        f.severity=e.severity as same_severity,
        f.false_positive_severity as reviewed_severity,
        coalesce(length(btrim(f.suppressed_reason))>0,false) as reason_present,
        x.expires_at,
        coalesce(x.severity=e.severity and x.reason=f.suppressed_reason
          and x.decided_at=f.resolved_at and x.reviewed_by_account_id is not null,false) as approval_matches
      from intake_entries e join findings f on f.id=e.finding_id
      left join workflow_exceptions x on x.finding_id=f.id and x.state='approved'
      where e.report_id=any(${ids}::uuid[])
      order by e.report_id,e.ordinal`;
    for (const record of rows) {
      const row = observation.parse(record);
      const group = targetIds.has(row.report_id) ? active : prior;
      const before = group.get(row.finding_id);
      if (!before || rank(row.severity) > rank(before.severity)) group.set(row.finding_id, row);
    }
  }
  const checked_at = now();
  const result = snapshot(active, prior, rule.threshold, checked_at);
  const outcome = evidence.some((r) => r.state !== 'complete')
    ? 'incomplete'
    : result.blocked
      ? 'block'
      : 'pass';
  return { checked_at, outcome, evidence, ...result } as const;
}

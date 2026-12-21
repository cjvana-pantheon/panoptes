import {
  type ComplianceFramework,
  type PostureRecord,
  REPORT_CLOSURE_NOTE,
  REPORT_DISCLAIMER,
  REPORT_HISTORY_NOTE,
  type UntrustedText,
  reportCases,
  reportDecisions,
  reportPercentage,
  untrusted,
} from '@panoptes/core';
import type { ExecutiveDigestSections } from './reports-coverage.js';
import { type InstallationIdentity, formatInstallationLabel } from './installation.js';

type ReportInput = PostureRecord &
  Partial<ExecutiveDigestSections> & { installation?: InstallationIdentity };

const FRAMEWORK_LABELS: Record<ComplianceFramework, string> = {
  soc2: 'SOC 2',
  iso27001: 'ISO 27001',
  nist_csf_2: 'NIST CSF 2.0',
  cis: 'CIS v8',
  owasp_asvs: 'OWASP ASVS',
  owasp_llm: 'OWASP LLM',
  cnsa2_pqc: 'CNSA 2.0 PQC',
};

// Entity-encode punctuation from excerpts, including Markdown table and HTML delimiters. Keep
// each value on one line and drop format controls so the surrounding table remains readable.
function cell(value: UntrustedText): string {
  return value.text
    .replace(/\s+/gu, ' ')
    .replace(/\p{C}/gu, '')
    .replace(/[^ \p{L}\p{N}\p{M}]/gu, (ch) => '&#' + String(ch.codePointAt(0)) + ';');
}

function instant(value: Date | null): string {
  return value === null ? 'None' : value.toISOString().replace('.000Z', 'Z');
}

type Column = string | number;

export function reportMarkdown(r: ReportInput): string {
  const lines: string[] = [
    REPORT_DISCLAIMER,
    '',
    '# Operations report',
    '',
    ...(r.installation ? [`Installation: ${formatInstallationLabel(r.installation)}`, ''] : []),
    `${r.days} ${r.days === 1 ? 'day' : 'days'} from ${instant(r.since)} through ${instant(r.until)}. Dates are UTC.`,
    '',
    `${r.open} open finding${r.open === 1 ? '' : 's'} (${r.overdue} overdue). ${r.cases.active} open case${r.cases.active === 1 ? '' : 's'} (${r.cases.overdue} overdue).`,
  ];
  function section(title: string, note: string, headers: string[], rows: Column[][]) {
    lines.push('', '## ' + title, '', note, '');
    if (!rows.length) {
      lines.push('No records.');
      return;
    }
    lines.push(
      '| ' + headers.join(' | ') + ' |',
      '| ' + headers.map(() => '---').join(' | ') + ' |'
    );
    for (const row of rows) lines.push('| ' + row.join(' | ') + ' |');
  }
  const changes = (row: PostureRecord['total']) => [
    row.opened,
    row.reopened,
    row.fixed,
    row.accepted_risk,
    row.false_positive,
    row.retired,
  ];
  const headers = ['Opened', 'Reopened', 'Fixed', 'Accepted', 'False positives', 'Retired'];
  section(
    'Finding changes',
    'The previous period is the same length.' + (r.reconstructed ? ' ' + REPORT_HISTORY_NOTE : ''),
    ['Period', ...headers],
    [
      ['Selected', ...changes(r.total)],
      ['Previous', ...changes(r.previous)],
    ]
  );
  lines.push('', reportCases(r.cases));
  if (r.kev_exposure) {
    const kev = r.kev_exposure;
    section(
      'KEV exposure and SLA backlog',
      `Open CISA KEV-flagged findings: ${kev.open_kev_findings}. Open Critical: ${kev.open_critical}. Open High: ${kev.open_high}. Overdue Critical/High: ${kev.open_critical_high_overdue}.`,
      ['Age bucket', 'All open findings', 'Critical and High open'],
      [
        ['<= 7d', kev.sla_age_buckets.le_7d, kev.critical_high_age_buckets.le_7d],
        ['8-30d', kev.sla_age_buckets.d8_to_30d, kev.critical_high_age_buckets.d8_to_30d],
        ['> 30d', kev.sla_age_buckets.gt_30d, kev.critical_high_age_buckets.gt_30d],
      ]
    );
  }
  if (r.attack_paths_summary) {
    const ap = r.attack_paths_summary;
    const sevSummary = (counts: typeof ap.open_by_severity) =>
      `critical=${counts.critical}, high=${counts.high}, medium=${counts.medium}, low=${counts.low}, info=${counts.info}`;
    section(
      'Attack paths',
      `Open chains: ${ap.open_total} (${sevSummary(ap.open_by_severity)}). Live confirmed: ${ap.live_confirmed_total} (${sevSummary(ap.live_confirmed_by_severity)}). Showing up to 5 highest-priority open chains.`,
      ['Chain', 'Severity', 'Live state', 'Score', 'Scope', 'Entry -> Target'],
      ap.top_chains.map((chain) => [
        cell(chain.title),
        chain.severity,
        chain.live_state,
        chain.score.toFixed(1),
        chain.repo ? `${cell(untrusted(chain.repo))}@${cell(untrusted(chain.branch))}` : 'Unscoped',
        `${cell(chain.entry_label)} -> ${cell(chain.target_label)}`,
      ])
    );
  }
  if (r.ciem_dspm_summary) {
    const cd = r.ciem_dspm_summary;
    section(
      'CIEM and DSPM exposure',
      `Latest CIEM snapshot: ${instant(cd.ciem_latest_snapshot_at)}.`,
      ['Surface', 'Total', 'Flagged', 'Detail'],
      [
        [
          'CIEM access graph',
          cd.ciem_total_entries,
          cd.ciem_overly_permissive,
          `${cd.ciem_high_risk_overly_permissive} high-risk overly permissive (bypass_rls/admin/public_access)`,
        ],
        [
          'DSPM classifications',
          cd.dspm_total_classifications,
          cd.dspm_sensitive_exposed_or_unencrypted,
          `${cd.dspm_public_exposed} public exposed, ${cd.dspm_unencrypted} plaintext unencrypted`,
        ],
      ]
    );
  }
  if (r.hosted_and_desktop_drift) {
    const drift = r.hosted_and_desktop_drift;
    const h = drift.hosted;
    const d = drift.desktop;
    section(
      'Hosted and desktop drift',
      `Hosted baselines (${h.total_enabled} enabled): ok=${h.ok}, drifted=${h.drifted}, not_run=${h.not_run}, error=${h.error} (last check ${instant(h.last_checked_at)}). Desktop release feeds (${d.total_enabled} enabled): ok=${d.ok}, drifted=${d.drifted}, not_run=${d.not_run}, error=${d.error}.`,
      ['Desktop app', 'Repository', 'Enabled', 'Live version', 'Status', 'Last checked'],
      d.feeds.map((feed) => [
        feed.app_key,
        cell(untrusted(feed.repo_name)),
        feed.enabled ? 'Yes' : 'No',
        feed.last_version === null ? 'None' : cell(feed.last_version),
        feed.last_status,
        instant(feed.last_checked_at),
      ])
    );
  }
  if (r.framework_readiness) {
    section(
      'Framework readiness',
      r.framework_readiness.note,
      ['Framework', 'Controls', 'Passing', 'Failing', 'Unverified', 'Verified %', 'Open findings'],
      r.framework_readiness.frameworks.map((fw) => [
        FRAMEWORK_LABELS[fw.framework],
        fw.total_controls,
        `${fw.passing_controls} (${fw.passing_pct}%)`,
        fw.failing_controls,
        fw.unverified_controls,
        `${fw.verified_pct}%`,
        fw.open_findings,
      ])
    );
  }
  if (r.live_telemetry_health) {
    const tel = r.live_telemetry_health;
    section(
      'Live telemetry health',
      `PostgreSQL security_monitor views active: ${tel.active_views} / ${tel.expected_views} (${tel.missing_views} missing, ${tel.errored_views} errored). Configured sources: ${tel.configured_sources} (${tel.fresh_sources} fresh). Active suppression rules: ${tel.active_suppression_rules}.`,
      [
        'Source',
        'Environment',
        'Fresh',
        'Outcome',
        'Views active',
        'Missing',
        'Errored',
        'Last run',
      ],
      tel.sources.map((src) => [
        cell(src.source),
        src.label ?? 'Unspecified',
        src.fresh ? 'Yes' : 'No',
        src.last_outcome ?? 'None',
        `${src.active_views} / ${tel.expected_views}`,
        src.missing_views,
        src.errored_views,
        instant(src.last_run_at),
      ])
    );
  }
  section(
    'Fixes by severity',
    REPORT_CLOSURE_NOTE,
    ['Severity', 'Fixed', 'Median days', 'On time'],
    r.resolution.map((row) => [
      row.severity,
      row.fixed,
      row.median_days?.toFixed(1) ?? 'Unknown',
      reportPercentage(row.on_time, row.targeted),
    ])
  );
  for (const [name, n, items] of [
    ['Highest open risks', r.open, r.risks],
    ['Most overdue findings', r.overdue, r.late],
  ] as const) {
    section(
      name,
      `Showing ${items.length} of ${n} active findings in this group. Long titles are shortened.`,
      ['Finding', 'Severity', 'Source', 'Due'],
      items.map((row) => [cell(row.title), row.severity, row.source, instant(row.due_at)])
    );
  }
  section(
    'Accepted risks',
    reportDecisions(r.accepted.length, r.total.accepted_risk),
    ['Finding', 'Severity', 'Source', 'Accepted', 'Reason'],
    r.accepted.map((row) => [
      cell(row.title),
      row.severity,
      row.source,
      instant(row.at),
      row.reason === null ? 'No reason recorded' : cell(row.reason),
    ])
  );
  section(
    'Operator handoffs',
    'Operators recorded these handoff outcomes during the selected period.',
    ['Action', 'Outcome', 'Count'],
    r.responses.map((row) => [cell(row.action), cell(row.state), row.total])
  );
  section(
    'Coverage and gaps',
    'Inventory and the latest 20 CI receipts cover reported workspaces only. Activity shows application events from the past 24 hours. Each provider group lists the oldest collection time.',
    ['Family', 'Subject', 'Status', 'Evidence', 'Time'],
    r.coverage.map((row) => [
      row.family,
      cell(row.subject),
      row.status,
      row.detail,
      instant(row.at),
    ])
  );
  section(
    'Detections',
    'Alerts in the selected period. The rule and its inputs reflect current state. A missing input can explain a zero.',
    ['Key', 'Enabled', 'Available', 'Current input', 'Last replay', 'Last run', 'Alerts'],
    r.detections.map((row) => [
      cell(row.key),
      row.enabled ? 'Yes' : 'No',
      row.usable ? 'Yes' : 'No',
      row.fed ? 'Yes' : 'No',
      row.replay_passed === null ? 'None' : row.replay_passed ? 'Passed' : 'Failed',
      instant(row.last_run_at),
      row.alerts,
    ])
  );
  section(
    'Control evidence',
    REPORT_DISCLAIMER + ' Counts overlap across frameworks.',
    ['Framework', 'Control', 'Focus', 'Checks', 'Open findings', 'Evidence'],
    r.controls.map((row) => [
      row.framework,
      row.id,
      row.title,
      row.checks.join(', ') || 'None',
      row.open ?? 'N/A',
      row.evidence,
    ])
  );
  const run = r.retention.last_run;
  lines.push(
    '',
    '## Activity retention',
    '',
    r.retention.policy,
    '',
    `The current cutoff is ${instant(r.retention.cutoff)}.`,
    run === null
      ? 'No cleanup recorded.'
      : `Latest cleanup on ${instant(run.updated_at)} removed ${run.removed} event${run.removed === 1 ? '' : 's'} before ${instant(run.cutoff)}. ${run.complete ? 'Complete.' : 'More batches remain.'}`
  );
  section(
    'Weekly changes',
    'Weeks start on Monday. Only changes within the selected period are counted.',
    ['Week', 'Severity', 'Source', ...headers],
    r.weekly.map((row) => [row.week, row.severity, row.source, ...changes(row)])
  );
  return lines.join('\n') + '\n';
}

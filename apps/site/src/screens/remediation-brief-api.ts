// Client schemas and pure formatting helpers for on-demand advisory remediation briefs
// and the upgraded executive security posture digest (Markdown + JSON export).
import { COMPLIANCE_FRAMEWORKS, type ComplianceFramework } from '@panoptes/core';
import { postureSchema } from '@panoptes/core/reports';
import { untrustedTextSchema } from '@panoptes/core/untrusted';
import { z } from 'zod';
import { ACTOR_KINDS, SEVERITIES } from '../enums.js';

const count = z.int().nonnegative();
const time = z.iso.datetime();

export const REMEDIATION_BRIEF_REFUSAL_REASONS = [
  'switched_off',
  'zdr_not_enforced',
  'key_missing',
  'profile_held',
  'budget_exceeded',
  'per_call_cap',
  'invalid_output',
  'provider_error',
] as const;
export type RemediationBriefRefusalReason = (typeof REMEDIATION_BRIEF_REFUSAL_REASONS)[number];

export const remediationBriefBodySchema = z.object({
  root_cause: untrustedTextSchema,
  impact: untrustedTextSchema,
  fix_steps: z.array(untrustedTextSchema),
  suggested_diff_guidance: untrustedTextSchema,
  verification_commands: z.array(untrustedTextSchema),
  pr_checklist: z.array(untrustedTextSchema),
  caveats: z.array(untrustedTextSchema),
});
export type RemediationBriefBodyView = z.output<typeof remediationBriefBodySchema>;

export const remediationBriefViewSchema = z.object({
  id: z.guid(),
  finding_id: z.guid(),
  evidence_hash: z.string().regex(/^[0-9a-f]{64}$/),
  body: remediationBriefBodySchema,
  model_call_id: z.guid().nullable(),
  model_used: z.string().nullable(),
  profile: z.string().nullable(),
  cost_micros: z.int().min(0).nullable(),
  tokens_in: z.int().min(0).nullable(),
  tokens_out: z.int().min(0).nullable(),
  created_by_kind: z.enum(ACTOR_KINDS),
  created_by_id: z.guid().nullable(),
  created_at: z.string(),
});
export type RemediationBriefView = z.output<typeof remediationBriefViewSchema>;

export const remediationBriefGetSchema = z.object({
  finding_id: z.guid(),
  current_evidence_hash: z.string().regex(/^[0-9a-f]{64}$/),
  stale: z.boolean(),
  brief: remediationBriefViewSchema.nullable(),
});
export type RemediationBriefGetResult = z.output<typeof remediationBriefGetSchema>;

export const remediationBriefRunSchema = z.object({
  status: z.enum(['ok', 'refused']),
  finding_id: z.guid(),
  current_evidence_hash: z.string().regex(/^[0-9a-f]{64}$/),
  cached: z.boolean(),
  stale: z.boolean(),
  brief: remediationBriefViewSchema.nullable(),
  refusal_reason: z.enum(REMEDIATION_BRIEF_REFUSAL_REASONS).nullable(),
  refusal_message: z.string().nullable(),
  model_call_id: z.guid().nullable(),
});
export type RemediationBriefRunResult = z.output<typeof remediationBriefRunSchema>;

const ageBucketsSchema = z.object({
  le_7d: count,
  d8_to_30d: count,
  gt_30d: count,
});

const severityCountsSchema = z.object({
  critical: count,
  high: count,
  medium: count,
  low: count,
  info: count,
});

export const executivePostureClientSchema = postureSchema(time).extend({
  markdown: untrustedTextSchema,
  kev_exposure: z.object({
    open_kev_findings: count,
    open_critical: count,
    open_high: count,
    open_critical_high_overdue: count,
    sla_age_buckets: ageBucketsSchema,
    critical_high_age_buckets: ageBucketsSchema,
  }),
  attack_paths_summary: z.object({
    open_total: count,
    live_confirmed_total: count,
    open_by_severity: severityCountsSchema,
    live_confirmed_by_severity: severityCountsSchema,
    top_chains: z.array(
      z.object({
        id: z.guid(),
        title: untrustedTextSchema,
        kind: z.enum(['path', 'combination']),
        severity: z.enum(SEVERITIES),
        score: z.number(),
        live_state: z.enum(['confirmed', 'absent', 'contradicted', 'not_checked']),
        repo: z.string(),
        branch: z.string(),
        entry_label: untrustedTextSchema,
        target_label: untrustedTextSchema,
      })
    ),
  }),
  ciem_dspm_summary: z.object({
    ciem_total_entries: count,
    ciem_overly_permissive: count,
    ciem_high_risk_overly_permissive: count,
    ciem_latest_snapshot_at: time.nullable(),
    dspm_total_classifications: count,
    dspm_public_exposed: count,
    dspm_unencrypted: count,
    dspm_sensitive_exposed_or_unencrypted: count,
  }),
  hosted_and_desktop_drift: z.object({
    hosted: z.object({
      total_enabled: count,
      ok: count,
      drifted: count,
      not_run: count,
      error: count,
      last_checked_at: time.nullable(),
    }),
    desktop: z.object({
      total_enabled: count,
      ok: count,
      drifted: count,
      not_run: count,
      error: count,
      feeds: z.array(
        z.object({
          app_key: z.string(),
          repo_name: z.string(),
          enabled: z.boolean(),
          last_version: untrustedTextSchema.nullable(),
          last_status: z.enum(['ok', 'drifted', 'not_run', 'error']),
          last_checked_at: time.nullable(),
        })
      ),
    }),
  }),
  framework_readiness: z.object({
    note: z.string(),
    frameworks: z.array(
      z.object({
        framework: z.enum(COMPLIANCE_FRAMEWORKS),
        total_controls: count,
        passing_controls: count,
        failing_controls: count,
        unverified_controls: count,
        open_findings: count,
        passing_pct: z.int().min(0).max(100),
        verified_pct: z.int().min(0).max(100),
      })
    ),
  }),
  live_telemetry_health: z.object({
    expected_views: z.int().positive(),
    configured_sources: count,
    fresh_sources: count,
    active_views: count,
    missing_views: count,
    errored_views: count,
    active_suppression_rules: count,
    sources: z.array(
      z.object({
        source: untrustedTextSchema,
        label: z.enum(['staging', 'production']).nullable(),
        configured: z.boolean(),
        fresh: z.boolean(),
        last_run_at: time.nullable(),
        last_outcome: z.enum(['collected', 'failed', 'not_run']).nullable(),
        active_views: count,
        missing_views: count,
        errored_views: count,
      })
    ),
  }),
});
export type ExecutivePostureReport = z.output<typeof executivePostureClientSchema>;

const FRAMEWORK_DISPLAY: Record<ComplianceFramework, string> = {
  soc2: 'SOC 2',
  iso27001: 'ISO 27001',
  nist_csf_2: 'NIST CSF 2.0',
  cis: 'CIS v8',
  owasp_asvs: 'OWASP ASVS',
  owasp_llm: 'OWASP LLM',
  cnsa2_pqc: 'CNSA 2.0 PQC',
};

export function frameworkLabel(framework: ComplianceFramework): string {
  return FRAMEWORK_DISPLAY[framework];
}

function cleanSingleLine(text: string): string {
  let out = '';
  for (const ch of text.replace(/\s+/g, ' ')) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;
    if (
      cp < 0x20 ||
      cp === 0x7f ||
      (cp >= 0x80 && cp <= 0x9f) ||
      cp === 0x061c ||
      cp === 0x200e ||
      cp === 0x200f ||
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2066 && cp <= 0x2069) ||
      cp === 0xfeff
    ) {
      continue;
    }
    out += ch;
  }
  return out.trim();
}

/**
 * Formats an advisory brief's PR checklist and verification commands as copyable Markdown
 * suitable for pasting into a pull request description.
 */
export function formatPrChecklistMarkdown(body: RemediationBriefBodyView, ruleId: string): string {
  const lines: string[] = [
    `### Remediation checklist (${cleanSingleLine(ruleId)})`,
    '',
    '> Advisory remediation brief drafted for engineering review. Verify changes before merging.',
    '',
  ];
  for (const item of body.pr_checklist) {
    const cleaned = cleanSingleLine(item.text);
    if (cleaned) lines.push(`- [ ] ${cleaned}`);
  }
  const cleanedCommands = body.verification_commands
    .map((cmd) => cleanSingleLine(cmd.text))
    .filter((cmd) => cmd.length > 0);
  if (cleanedCommands.length > 0) {
    let longestRun = 0;
    for (const cmd of cleanedCommands) {
      for (const match of cmd.matchAll(/`+/g)) {
        if (match[0].length > longestRun) longestRun = match[0].length;
      }
    }
    const fence = '`'.repeat(Math.max(3, longestRun + 1));
    lines.push('', '#### Verification commands', '', `${fence}bash`, ...cleanedCommands, fence);
  }
  return lines.join('\n') + '\n';
}

/**
 * Produces the client-side JSON export filename and structured JSON payload (omitting the
 * rendered Markdown string so the JSON artifact stays strictly machine-readable).
 */
export function buildPostureJsonExport(report: ExecutivePostureReport): {
  filename: string;
  content: string;
} {
  const { markdown: _markdown, ...structured } = report;
  void _markdown;
  return {
    filename: `panoptes-posture-${report.until.slice(0, 10)}.json`,
    content: JSON.stringify(structured, null, 2) + '\n',
  };
}

export function refusalBannerCopy(
  reason: RemediationBriefRefusalReason | null,
  fallbackMessage: string | null
): string {
  if (fallbackMessage && fallbackMessage.trim()) return fallbackMessage;
  switch (reason) {
    case 'switched_off':
      return 'AI model use is disabled in Settings -> Models & budget.';
    case 'zdr_not_enforced':
      return 'Zero data retention is not confirmed for the active provider in Settings -> Models & budget.';
    case 'key_missing':
      return 'The API service has no key for the active model provider.';
    case 'profile_held':
      return 'The investigation model profile is held pending review in Settings -> Models & budget.';
    case 'budget_exceeded':
      return 'The daily or monthly AI spend cap has been reached.';
    case 'per_call_cap':
      return 'This finding exceeds the per-call spend cap for the investigation profile.';
    case 'invalid_output':
      return 'The model returned an invalid remediation brief. Nothing was saved.';
    case 'provider_error':
    default:
      return 'The model provider could not complete the brief right now. Try again shortly.';
  }
}

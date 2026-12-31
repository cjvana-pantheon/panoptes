import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  ACTIVE_MITIGATION_RULE_MODES,
  FALSE_POSITIVE_RISKS,
  FOLLOWUP_PRIORITY_BY_SEVERITY,
  FOLLOWUP_RECOMMENDED_DUE_DAYS,
  MITIGATION_CLASSIFICATION,
  MITIGATION_DISCLAIMER,
  MITIGATION_EXPIRING_SOON_HOURS,
  MITIGATION_KINDS,
  MITIGATION_LIFECYCLE_ALERT_KINDS,
  MITIGATION_MAX_TTL_DAYS_HARD,
  MITIGATION_RECOMMENDED_TTL_DAYS,
  MITIGATION_RULE_MODES,
  MITIGATION_TTL_CEILING_DAYS,
  NATIVE_WAF_PROVIDERS,
  REMEDIATION_FOLLOWUP_PRIORITIES,
  REMEDIATION_FOLLOWUP_STATUSES,
  REMEDIATION_KINDS,
  REMEDIATION_TECH_STACKS,
  WAF_PROVIDERS,
  buildRemediationTicketMarkdown,
  canTransitionFollowupStatus,
  canTransitionMitigationMode,
  detectRemediationTechStack,
  evaluateMitigationLifecycleAlerts,
  findingMitigationFromRow,
  findingMitigationRecords,
  isHostMitigationKind,
  mitigationCreateSchema,
  remediationFollowupCreateSchema,
  remediationFollowupFromRow,
  remediationFollowupRecords,
  resolveBoundedMitigationExpiry,
  validateFollowupStatusTransition,
  validateMitigationModeTransition,
  validateMitigationTtl,
  validateMitigationTtlDays,
} from './remediation-followups.js';
import { PanoptesError } from './errors.js';
import { untrusted } from './untrusted.js';

const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;

function assertPureAscii(text: string, label: string): void {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    const valid = code === 0x0a || (code >= 0x20 && code <= 0x7e);
    expect(valid, `${label} char at ${i} (U+${code.toString(16)}) must be printable ASCII`).toBe(
      true
    );
  }
}

describe('remediation-followups: TableRecord schemas & SQL contract alignment', () => {
  it('matches 0088_waf_mitigations_and_remediation_followups.sql columns, nullability, and untrusted markers', () => {
    const mitTable = findingMitigationRecords.finding_mitigations;
    const expectedMitCols = [
      'id',
      'finding_id',
      'case_id',
      'mitigation_kind',
      'provider',
      'rule_name',
      'rule_expression',
      'rule_mode',
      'target_scope',
      'false_positive_risk',
      'coverage_gaps',
      'rollout_notes',
      'deployed_reference',
      'deployed_at',
      'expires_at',
      'retired_at',
      'retirement_reason',
      'checked_at',
      'checked_by_account_id',
      'check_evidence',
      'created_by_kind',
      'created_by_id',
      'created_at',
      'updated_at',
    ].sort();
    expect(Object.keys(mitTable.row.shape).sort()).toEqual(expectedMitCols);
    expect(Object.keys(mitTable.schema.shape).sort()).toEqual(expectedMitCols);

    const mitNullable = Object.entries(mitTable.row.shape)
      .filter(([, s]) => s.safeParse(null).success)
      .map(([k]) => k)
      .sort();
    expect(mitNullable).toEqual(
      [
        'case_id',
        'check_evidence',
        'checked_at',
        'checked_by_account_id',
        'created_by_id',
        'deployed_at',
        'deployed_reference',
        'retired_at',
        'retirement_reason',
        'rollout_notes',
      ].sort()
    );
    for (const key of mitTable.untrusted) {
      expect(expectedMitCols).toContain(key);
    }

    const fuTable = remediationFollowupRecords.remediation_followups;
    const expectedFuCols = [
      'id',
      'finding_id',
      'mitigation_id',
      'title',
      'root_cause_summary',
      'fix_plan',
      'verification_criteria',
      'remediation_kind',
      'status',
      'priority',
      'owner_account_id',
      'due_at',
      'tracking_ref',
      'verification_evidence',
      'waf_cleanup_required',
      'waf_retired_at',
      'completed_at',
      'verified_at',
      'verified_by_account_id',
      'created_by_kind',
      'created_by_id',
      'created_at',
      'updated_at',
    ].sort();
    expect(Object.keys(fuTable.row.shape).sort()).toEqual(expectedFuCols);
    expect(Object.keys(fuTable.schema.shape).sort()).toEqual(expectedFuCols);

    const fuNullable = Object.entries(fuTable.row.shape)
      .filter(([, s]) => s.safeParse(null).success)
      .map(([k]) => k)
      .sort();
    expect(fuNullable).toEqual(
      [
        'completed_at',
        'created_by_id',
        'mitigation_id',
        'owner_account_id',
        'tracking_ref',
        'verification_evidence',
        'verified_at',
        'verified_by_account_id',
        'waf_retired_at',
      ].sort()
    );
    for (const key of fuTable.untrusted) {
      expect(expectedFuCols).toContain(key);
    }
  });

  it('wraps all operator and evidence strings in untrusted markers and strips extra columns', () => {
    const now = new Date('2026-06-01T12:00:00.000Z');
    const expires = new Date(now.getTime() + 14 * DAY_MS);

    const rawMitigation = {
      id: randomUUID(),
      finding_id: randomUUID(),
      case_id: null,
      mitigation_kind: 'waf_rule',
      provider: 'cloudflare',
      rule_name: 'panoptes-temp-cloudflare-sqli-api-v1-orders',
      rule_expression: 'starts_with(http.request.uri.path, "/api/v1/orders")',
      rule_mode: 'audit_only',
      target_scope: 'host=api.example.com path=/api/v1/orders',
      false_positive_risk: 'medium',
      coverage_gaps: ['Does not catch second-order SQLi'],
      rollout_notes: 'Staged in Cloudflare log mode for 48h observation.',
      deployed_reference: 'cf-ruleset-001',
      deployed_at: now,
      expires_at: expires,
      retired_at: null,
      retirement_reason: null,
      checked_at: now,
      checked_by_account_id: randomUUID(),
      check_evidence: 'A probe from the staging host was refused.',
      created_by_kind: 'account',
      created_by_id: randomUUID(),
      created_at: now,
      updated_at: now,
      extra_unlisted: 'drop-me',
    };

    const parsedMit = findingMitigationFromRow(rawMitigation);
    expect(parsedMit).not.toHaveProperty('extra_unlisted');
    expect(parsedMit.rule_name).toEqual({
      untrusted: true,
      text: rawMitigation.rule_name,
    });
    expect(parsedMit.rule_expression).toEqual({
      untrusted: true,
      text: rawMitigation.rule_expression,
    });
    expect(parsedMit.target_scope).toEqual({
      untrusted: true,
      text: rawMitigation.target_scope,
    });
    expect(parsedMit.check_evidence).toEqual({
      untrusted: true,
      text: rawMitigation.check_evidence,
    });
    expect(parsedMit.coverage_gaps).toEqual({
      untrusted: true,
      text: JSON.stringify(rawMitigation.coverage_gaps),
    });
    expect(parsedMit.rollout_notes).toEqual({
      untrusted: true,
      text: rawMitigation.rollout_notes,
    });
    expect(parsedMit.deployed_reference).toEqual({
      untrusted: true,
      text: rawMitigation.deployed_reference,
    });
    expect(parsedMit.retirement_reason).toBeNull();

    // Non-array coverage_gaps must fail validation.
    expect(() => findingMitigationFromRow({ ...rawMitigation, coverage_gaps: {} })).toThrow();

    const rawFollowup = {
      id: randomUUID(),
      finding_id: rawMitigation.finding_id,
      mitigation_id: rawMitigation.id,
      title: 'Parameterize SQL queries in demo/api-service orders handler',
      root_cause_summary: 'Raw SQL string concatenation on order filter.',
      fix_plan: 'Migrate to parameterized query builder and add regression tests.',
      verification_criteria: 'Opengrep scan returns zero SQLi findings on main branch.',
      remediation_kind: 'code_fix',
      status: 'pr_opened',
      priority: 'p1_urgent',
      owner_account_id: randomUUID(),
      due_at: expires,
      tracking_ref: 'https://github.com/northwind-ledger/api-service/pull/412',
      verification_evidence: { pr_number: 412, ci_check: 'pending' },
      waf_cleanup_required: true,
      waf_retired_at: null,
      completed_at: null,
      verified_at: null,
      verified_by_account_id: null,
      created_by_kind: 'account',
      created_by_id: randomUUID(),
      created_at: now,
      updated_at: now,
      unknown_extra: 123,
    };

    const parsedFu = remediationFollowupFromRow(rawFollowup);
    expect(parsedFu).not.toHaveProperty('unknown_extra');
    expect(parsedFu.title).toEqual({ untrusted: true, text: rawFollowup.title });
    expect(parsedFu.root_cause_summary).toEqual({
      untrusted: true,
      text: rawFollowup.root_cause_summary,
    });
    expect(parsedFu.fix_plan).toEqual({ untrusted: true, text: rawFollowup.fix_plan });
    expect(parsedFu.verification_criteria).toEqual({
      untrusted: true,
      text: rawFollowup.verification_criteria,
    });
    expect(parsedFu.tracking_ref).toEqual({ untrusted: true, text: rawFollowup.tracking_ref });
    expect(parsedFu.verification_evidence).toEqual({
      untrusted: true,
      text: JSON.stringify(rawFollowup.verification_evidence),
    });

    // Nullable untrusted fields stay null when absent.
    const minimalFu = remediationFollowupFromRow({
      ...rawFollowup,
      tracking_ref: null,
      verification_evidence: null,
    });
    expect(minimalFu.tracking_ref).toBeNull();
    expect(minimalFu.verification_evidence).toBeNull();

    // Non-object verification_evidence must fail validation.
    expect(() =>
      remediationFollowupFromRow({ ...rawFollowup, verification_evidence: ['bad'] })
    ).toThrow();
  });

  it('names the control instead of a WAF rule in the ticket and the cleanup alert', () => {
    const ticket = (mitigation_kind?: 'host_firewall' | 'waf_rule') =>
      buildRemediationTicketMarkdown({
        title: 'Metadata service reachable from build hosts',
        remediation_kind: 'config_hardening',
        root_cause_summary: 'Build hosts can reach the metadata service.',
        fix_plan: 'Require signed metadata requests.',
        verification_criteria: 'A build host cannot read the credentials.',
        mitigation: { provider: 'other', rule_name: 'block-metadata', mitigation_kind },
      });
    const runbook = ticket('host_firewall').split('## 4.')[1]!;
    expect(runbook).toContain('| Control | Host firewall |');
    expect(runbook).toContain('Remove `block-metadata`');
    expect(runbook).not.toMatch(/WAF (?:Rule|Retirement|Mitigation|\/ Edge)/);
    expect(ticket('waf_rule')).toBe(ticket());

    const now = new Date('2026-06-01T12:00:00.000Z');
    const action = (mitigation_kind: 'seccomp_profile' | 'waf_rule') =>
      evaluateMitigationLifecycleAlerts(
        [
          {
            id: randomUUID(),
            finding_id: randomUUID(),
            mitigation_kind,
            rule_mode: 'enforcing',
            expires_at: new Date(now.getTime() + DAY_MS),
            finding_status: 'fixed',
          },
        ],
        [],
        now
      ).alerts.find((alert) => alert.kind === 'waf_cleanup_needed')?.recommended_action;
    expect(action('waf_rule')).toContain('WAF provider');
    expect(action('seccomp_profile')).toContain('host or cluster');
    expect(action('seccomp_profile')).not.toContain('WAF');
  });

  it('exports pure ASCII framing disclaimer and exact closed enum sets', () => {
    expect(MITIGATION_CLASSIFICATION).toBe('temporary_mitigation');
    assertPureAscii(MITIGATION_DISCLAIMER, 'MITIGATION_DISCLAIMER');
    expect(MITIGATION_DISCLAIMER.toLowerCase()).toContain('temporary');
    expect(MITIGATION_DISCLAIMER.toLowerCase()).toContain('does not close');
    expect(MITIGATION_DISCLAIMER.toLowerCase()).toContain('sla');

    expect(MITIGATION_KINDS).toEqual([
      'waf_rule',
      'rate_limit',
      'edge_block',
      'feature_flag',
      'network_acl',
      'seccomp_profile',
      'host_firewall',
      'k8s_network_policy',
    ]);
    expect(MITIGATION_KINDS.filter(isHostMitigationKind)).toEqual([
      'seccomp_profile',
      'host_firewall',
      'k8s_network_policy',
    ]);
    expect(NATIVE_WAF_PROVIDERS).toEqual([
      'cloudflare',
      'aws_waf',
      'modsecurity',
      'nginx',
      'cloud_armor',
      'fastly',
      'envoy',
    ]);
    expect(WAF_PROVIDERS).toEqual([...NATIVE_WAF_PROVIDERS, 'other']);
    expect(WAF_PROVIDERS).toHaveLength(8);
    expect(MITIGATION_RULE_MODES).toEqual([
      'suggested',
      'audit_only',
      'enforcing',
      'retired',
      'rejected',
    ]);
    expect(ACTIVE_MITIGATION_RULE_MODES).toEqual(['audit_only', 'enforcing']);
    expect(FALSE_POSITIVE_RISKS).toEqual(['low', 'medium', 'high']);
    expect(REMEDIATION_KINDS).toEqual([
      'code_fix',
      'dependency_upgrade',
      'config_hardening',
      'architecture_change',
      'secret_rotation',
    ]);
    expect(REMEDIATION_FOLLOWUP_STATUSES).toEqual([
      'open',
      'in_progress',
      'pr_opened',
      'awaiting_verification',
      'verified_fixed',
      'blocked',
      'cancelled',
    ]);
    expect(REMEDIATION_FOLLOWUP_PRIORITIES).toEqual([
      'p0_immediate',
      'p1_urgent',
      'p2_scheduled',
      'p3_backlog',
    ]);
    expect(MITIGATION_LIFECYCLE_ALERT_KINDS).toEqual([
      'expiring_soon',
      'expired_while_unfixed',
      'waf_cleanup_needed',
      'overdue_remediation_followup',
      'unpaired_mitigation',
    ]);
    expect(MITIGATION_EXPIRING_SOON_HOURS).toBe(72);
    expect(MITIGATION_MAX_TTL_DAYS_HARD).toBe(90);
    expect(FOLLOWUP_RECOMMENDED_DUE_DAYS.critical).toBe(7);
    expect(FOLLOWUP_PRIORITY_BY_SEVERITY.critical).toBe('p0_immediate');
  });
});

describe('remediation-followups: TTL ceiling enforcement', () => {
  it('enforces severity-tiered TTL ceilings (critical<=30d, high<=60d, medium/low/info<=90d)', () => {
    expect(MITIGATION_TTL_CEILING_DAYS).toEqual({
      critical: 30,
      high: 60,
      medium: 90,
      low: 90,
      info: 90,
    });
    expect(MITIGATION_RECOMMENDED_TTL_DAYS).toEqual({
      critical: 7,
      high: 14,
      medium: 30,
      low: 45,
      info: 45,
    });

    const created = new Date('2026-06-01T00:00:00.000Z');
    expect(
      validateMitigationTtl({
        severity: 'critical',
        created_at: created,
        expires_at: new Date(created.getTime() + 30 * DAY_MS),
      })
    ).toEqual({ ok: true, ttl_days: 30, max_ttl_days: 30 });

    expect(
      validateMitigationTtl({
        severity: 'critical',
        created_at: created,
        expires_at: new Date(created.getTime() + 31 * DAY_MS),
      })
    ).toMatchObject({ ok: false, code: 'exceeds_severity_ttl_ceiling', max_ttl_days: 30 });

    expect(
      validateMitigationTtl({
        severity: 'high',
        created_at: created,
        expires_at: new Date(created.getTime() + 60 * DAY_MS),
      })
    ).toEqual({ ok: true, ttl_days: 60, max_ttl_days: 60 });

    expect(
      validateMitigationTtl({
        severity: 'high',
        created_at: created,
        expires_at: new Date(created.getTime() + 61 * DAY_MS),
      })
    ).toMatchObject({ ok: false, code: 'exceeds_severity_ttl_ceiling', max_ttl_days: 60 });

    expect(
      validateMitigationTtl({
        severity: 'medium',
        created_at: created,
        expires_at: new Date(created.getTime() + 90 * DAY_MS),
      })
    ).toEqual({ ok: true, ttl_days: 90, max_ttl_days: 90 });

    expect(
      validateMitigationTtl({
        severity: 'low',
        created_at: created,
        expires_at: new Date(created.getTime() + 91 * DAY_MS),
      })
    ).toMatchObject({ ok: false, code: 'exceeds_hard_ttl_ceiling', max_ttl_days: 90 });

    expect(
      validateMitigationTtl({
        severity: 'info',
        created_at: created,
        expires_at: created,
      })
    ).toMatchObject({ ok: false, code: 'expires_before_created' });

    expect(
      validateMitigationTtl({
        severity: 'critical',
        created_at: created,
        expires_at: new Date(Number.NaN),
      })
    ).toMatchObject({ ok: false, code: 'invalid_timestamp' });
  });

  it('validates whole-day TTLs and resolves bounded expiry timestamps', () => {
    const created = new Date('2026-06-01T00:00:00.000Z');
    expect(validateMitigationTtlDays('critical', 7)).toEqual({ ok: true, max_ttl_days: 30 });
    expect(validateMitigationTtlDays('critical', 0).ok).toBe(false);
    expect(validateMitigationTtlDays('critical', 7.5).ok).toBe(false);
    expect(validateMitigationTtlDays('critical', 31).ok).toBe(false);
    expect(validateMitigationTtlDays('medium', 91).ok).toBe(false);

    const defaulted = resolveBoundedMitigationExpiry({
      severity: 'critical',
      created_at: created,
    });
    expect(defaulted.ttl_days).toBe(7);
    expect(defaulted.expires_at.getTime()).toBe(created.getTime() + 7 * DAY_MS);

    expect(() =>
      resolveBoundedMitigationExpiry({
        severity: 'critical',
        created_at: created,
        ttl_days: 45,
      })
    ).toThrow(PanoptesError);
  });
});

describe('remediation-followups: state transition validators & input schemas', () => {
  it('enforces mitigation mode transitions and terminal retirement boundaries', () => {
    expect(canTransitionMitigationMode('suggested', 'audit_only')).toBe(true);
    expect(canTransitionMitigationMode('audit_only', 'enforcing')).toBe(true);
    expect(canTransitionMitigationMode('enforcing', 'audit_only')).toBe(true);
    expect(canTransitionMitigationMode('enforcing', 'retired')).toBe(true);
    expect(canTransitionMitigationMode('retired', 'enforcing')).toBe(false);
    expect(canTransitionMitigationMode('retired', 'audit_only')).toBe(false);
    expect(canTransitionMitigationMode('rejected', 'audit_only')).toBe(false);

    const directEnforce = validateMitigationModeTransition({
      from: 'suggested',
      to: 'enforcing',
    });
    expect(directEnforce.ok).toBe(true);
    if (directEnforce.ok) {
      expect(directEnforce.warning).toContain('audit_only');
    }

    const retireWithoutReason = validateMitigationModeTransition({
      from: 'enforcing',
      to: 'retired',
      retirement_reason: '   ',
      retired_at: new Date('2026-06-10T00:00:00.000Z'),
    });
    expect(retireWithoutReason.ok).toBe(false);

    // Retiring must reject omitted (undefined), explicit null, and invalid Date retired_at.
    const retireOmittedTimestamp = validateMitigationModeTransition({
      from: 'enforcing',
      to: 'retired',
      retirement_reason: 'Root-cause patch merged.',
    });
    expect(retireOmittedTimestamp.ok).toBe(false);

    const retireNullTimestamp = validateMitigationModeTransition({
      from: 'enforcing',
      to: 'retired',
      retirement_reason: 'Root-cause patch merged.',
      retired_at: null,
    });
    expect(retireNullTimestamp.ok).toBe(false);

    const retireInvalidTimestamp = validateMitigationModeTransition({
      from: 'enforcing',
      to: 'retired',
      retirement_reason: 'Root-cause patch merged.',
      retired_at: new Date(Number.NaN),
    });
    expect(retireInvalidTimestamp.ok).toBe(false);

    const retireAuditOmittedTimestamp = validateMitigationModeTransition({
      from: 'audit_only',
      to: 'retired',
      retirement_reason: 'Superseded by code fix.',
    });
    expect(retireAuditOmittedTimestamp.ok).toBe(false);

    const retireOk = validateMitigationModeTransition({
      from: 'enforcing',
      to: 'retired',
      retirement_reason: 'Root-cause SQLi patch verified absent in scan #42.',
      retired_at: new Date('2026-06-10T00:00:00.000Z'),
    });
    expect(retireOk).toEqual({ ok: true, warning: null });

    const resurrect = validateMitigationModeTransition({
      from: 'retired',
      to: 'enforcing',
    });
    expect(resurrect.ok).toBe(false);
  });

  it('enforces remediation follow-up transitions and blocks WAF-only closure', () => {
    expect(canTransitionFollowupStatus('open', 'in_progress')).toBe(true);
    expect(canTransitionFollowupStatus('pr_opened', 'verified_fixed')).toBe(true);
    expect(canTransitionFollowupStatus('blocked', 'verified_fixed')).toBe(false);
    expect(canTransitionFollowupStatus('verified_fixed', 'open')).toBe(true);

    // verified_fixed requires verified_at.
    expect(
      validateFollowupStatusTransition({
        from: 'awaiting_verification',
        to: 'verified_fixed',
      }).ok
    ).toBe(false);

    // WAF-only evidence can NEVER close a remediation follow-up.
    const wafOnlyAttempt = validateFollowupStatusTransition({
      from: 'awaiting_verification',
      to: 'verified_fixed',
      verified_at: new Date('2026-06-10T00:00:00.000Z'),
      verification_evidence: { waf_only: true },
    });
    expect(wafOnlyAttempt.ok).toBe(false);

    // Verified fix with active WAF mitigation triggers waf_cleanup_reminder.
    const verifiedWithActiveWaf = validateFollowupStatusTransition({
      from: 'awaiting_verification',
      to: 'verified_fixed',
      verified_at: new Date('2026-06-10T00:00:00.000Z'),
      verification_evidence: { scan_run_id: 'scan-104', commit_sha: 'a'.repeat(40) },
      has_active_mitigation: true,
    });
    expect(verifiedWithActiveWaf.ok).toBe(true);
    if (verifiedWithActiveWaf.ok) {
      expect(verifiedWithActiveWaf.waf_cleanup_reminder).toBe(true);
      expect(verifiedWithActiveWaf.warning).toContain('Retire');
    }
  });

  it('rejects control characters in single-line input schemas', () => {
    expect(
      mitigationCreateSchema.safeParse({
        finding_id: randomUUID(),
        provider: 'cloudflare',
        rule_name: 'bad\nrule-name',
        rule_expression: 'http.request.uri.path eq "/api"',
        target_scope: 'path=/api',
        false_positive_risk: 'low',
      }).success
    ).toBe(false);

    expect(
      remediationFollowupCreateSchema.safeParse({
        finding_id: randomUUID(),
        title: 'Fix SQLi in orders handler',
        root_cause_summary: 'Raw SQL string interpolation.',
        fix_plan: 'Use parameterized queries.',
        verification_criteria: 'Opengrep passes cleanly.',
        remediation_kind: 'code_fix',
        due_at: '2026-07-01T00:00:00.000Z',
      }).success
    ).toBe(true);

    // Confirm newly added native providers fastly and envoy pass mitigationCreateSchema.
    for (const provider of ['fastly', 'envoy'] as const) {
      expect(
        mitigationCreateSchema.safeParse({
          finding_id: randomUUID(),
          provider,
          rule_name: `panoptes-temp-${provider}-sqli-api`,
          rule_expression: 'audit-first temporary mitigation expression',
          target_scope: 'path=/api/v1/orders',
          false_positive_risk: 'medium',
        }).success
      ).toBe(true);
    }
  });
});

describe('remediation-followups: evaluateMitigationLifecycleAlerts', () => {
  const now = new Date('2026-06-15T12:00:00.000Z');

  it('detects all 5 lifecycle alert kinds accurately and deterministically', () => {
    const fExpiring = randomUUID();
    const fExpired = randomUUID();
    const fCleanup = randomUUID();
    const fOverdue = randomUUID();
    const fUnpaired = randomUUID();
    const fHealthy = randomUUID();

    const mExpiring = randomUUID();
    const mExpired = randomUUID();
    const mCleanup = randomUUID();
    const mUnpaired = randomUUID();
    const mHealthy = randomUUID();
    const mRetired = randomUUID();

    const fuExpiring = randomUUID();
    const fuExpired = randomUUID();
    const fuCleanup = randomUUID();
    const fuOverdue = randomUUID();
    const fuHealthy = randomUUID();

    const result = evaluateMitigationLifecycleAlerts(
      [
        // 1. Expiring in 24h while finding still open (paired with open follow-up).
        {
          id: mExpiring,
          finding_id: fExpiring,
          provider: 'cloudflare',
          rule_mode: 'enforcing',
          expires_at: new Date(now.getTime() + 24 * HOUR_MS),
          finding_status: 'open',
          finding_severity: 'high',
        },
        // 2. Expired 12h ago while finding still open (paired with open follow-up).
        {
          id: mExpired,
          finding_id: fExpired,
          provider: 'aws_waf',
          rule_mode: 'enforcing',
          expires_at: new Date(now.getTime() - 12 * HOUR_MS),
          finding_status: 'triaged',
          finding_severity: 'critical',
        },
        // 3. Linked follow-up is verified_fixed, yet WAF rule is still enforcing!
        {
          id: mCleanup,
          finding_id: fCleanup,
          provider: 'modsecurity',
          rule_mode: 'enforcing',
          expires_at: new Date(now.getTime() + 5 * DAY_MS),
          finding_status: 'fixed',
          finding_severity: 'high',
        },
        // 4. Active mitigation with NO open follow-up -> unpaired_mitigation.
        {
          id: mUnpaired,
          finding_id: fUnpaired,
          provider: 'nginx',
          rule_mode: 'audit_only',
          expires_at: new Date(now.getTime() + 10 * DAY_MS),
          finding_status: 'open',
          finding_severity: 'high',
        },
        // 5. Healthy active mitigation (>72h to expiry, paired with non-overdue open follow-up).
        {
          id: mHealthy,
          finding_id: fHealthy,
          provider: 'cloud_armor',
          rule_mode: 'audit_only',
          expires_at: new Date(now.getTime() + 10 * DAY_MS),
          finding_status: 'open',
          finding_severity: 'medium',
        },
        // 6. Retired mitigation (must be ignored).
        {
          id: mRetired,
          finding_id: fHealthy,
          provider: 'cloudflare',
          rule_mode: 'retired',
          expires_at: new Date(now.getTime() - 5 * DAY_MS),
          retired_at: new Date(now.getTime() - 6 * DAY_MS),
          finding_status: 'open',
        },
      ],
      [
        {
          id: fuExpiring,
          finding_id: fExpiring,
          mitigation_id: mExpiring,
          status: 'pr_opened',
          priority: 'p1_urgent',
          due_at: new Date(now.getTime() + 3 * DAY_MS),
        },
        {
          id: fuExpired,
          finding_id: fExpired,
          mitigation_id: mExpired,
          status: 'in_progress',
          priority: 'p0_immediate',
          due_at: new Date(now.getTime() + 2 * DAY_MS),
        },
        {
          id: fuCleanup,
          finding_id: fCleanup,
          mitigation_id: mCleanup,
          status: 'verified_fixed',
          priority: 'p1_urgent',
          due_at: new Date(now.getTime() - 2 * DAY_MS),
          waf_cleanup_required: true,
          waf_retired_at: null,
        },
        {
          id: fuOverdue,
          finding_id: fOverdue,
          mitigation_id: null,
          status: 'open',
          priority: 'p0_immediate',
          due_at: new Date(now.getTime() - 48 * HOUR_MS),
        },
        {
          id: fuHealthy,
          finding_id: fHealthy,
          mitigation_id: mHealthy,
          status: 'in_progress',
          priority: 'p2_scheduled',
          due_at: new Date(now.getTime() + 14 * DAY_MS),
        },
      ],
      now
    );

    expect(result.counts).toEqual({
      expiring_soon: 1,
      expired_while_unfixed: 1,
      waf_cleanup_needed: 1,
      overdue_remediation_followup: 1,
      unpaired_mitigation: 1,
    });
    expect(result.total_alerts).toBe(5);
    expect(result.has_blocking_gaps).toBe(true);

    // Check critical alerts sort first and each alert has exact linkage and pure ASCII copy.
    expect(result.alerts[0]?.severity).toBe('critical');
    for (const alert of result.alerts) {
      assertPureAscii(alert.summary, alert.kind);
      assertPureAscii(alert.recommended_action, alert.kind);
    }

    const expiringAlert = result.alerts.find((a) => a.kind === 'expiring_soon');
    expect(expiringAlert).toMatchObject({
      finding_id: fExpiring,
      mitigation_id: mExpiring,
      followup_id: fuExpiring,
      hours_delta: 24,
    });

    const overdueAlert = result.alerts.find((a) => a.kind === 'overdue_remediation_followup');
    expect(overdueAlert).toMatchObject({
      finding_id: fOverdue,
      followup_id: fuOverdue,
      severity: 'critical',
      hours_delta: -48,
    });

    const cleanupAlert = result.alerts.find((a) => a.kind === 'waf_cleanup_needed');
    expect(cleanupAlert).toMatchObject({
      finding_id: fCleanup,
      mitigation_id: mCleanup,
      followup_id: fuCleanup,
    });
  });

  it('handles 72h exact threshold, cancelled follow-ups, and verified follow-ups needing WAF cleanup', () => {
    const f1 = randomUUID();
    const f2 = randomUUID();
    const m1 = randomUUID();
    const fu1 = randomUUID();
    const fu2 = randomUUID();

    // Exactly 72h remaining triggers expiring_soon; 72.1h does not.
    const at72h = evaluateMitigationLifecycleAlerts(
      [
        {
          id: m1,
          finding_id: f1,
          rule_mode: 'audit_only',
          expires_at: new Date(now.getTime() + 72 * HOUR_MS),
        },
      ],
      [
        {
          id: fu1,
          finding_id: f1,
          mitigation_id: m1,
          status: 'open',
          due_at: new Date(now.getTime() + 10 * DAY_MS),
        },
        // Cancelled follow-up past due_at must NOT fire overdue_remediation_followup.
        {
          id: randomUUID(),
          finding_id: randomUUID(),
          status: 'cancelled',
          due_at: new Date(now.getTime() - 10 * DAY_MS),
        },
        // Verified follow-up with waf_cleanup_required=true and no waf_retired_at fires waf_cleanup_needed
        // even when its mitigation record was not passed in the mitigations slice.
        {
          id: fu2,
          finding_id: f2,
          mitigation_id: randomUUID(),
          status: 'verified_fixed',
          due_at: new Date(now.getTime() - 2 * DAY_MS),
          waf_cleanup_required: true,
          waf_retired_at: null,
        },
      ],
      now
    );

    expect(at72h.counts.expiring_soon).toBe(1);
    expect(at72h.counts.overdue_remediation_followup).toBe(0);
    expect(at72h.counts.waf_cleanup_needed).toBe(1);
    expect(at72h.has_blocking_gaps).toBe(false);

    const above72h = evaluateMitigationLifecycleAlerts(
      [
        {
          id: m1,
          finding_id: f1,
          rule_mode: 'audit_only',
          expires_at: new Date(now.getTime() + 73 * HOUR_MS),
        },
      ],
      [
        {
          id: fu1,
          finding_id: f1,
          mitigation_id: m1,
          status: 'open',
          due_at: new Date(now.getTime() + 10 * DAY_MS),
        },
      ],
      now
    );
    expect(above72h.total_alerts).toBe(0);
  });

  it('ignores non-fixed closed findings (false_positive / retired) for expiry and unpaired alerts', () => {
    const result = evaluateMitigationLifecycleAlerts(
      [
        {
          id: randomUUID(),
          finding_id: randomUUID(),
          rule_mode: 'audit_only',
          expires_at: new Date(now.getTime() - 5 * HOUR_MS),
          finding_status: 'false_positive',
        },
      ],
      [],
      now
    );
    expect(result.total_alerts).toBe(0);
  });

  it('never lets a historical verified_fixed follow-up override an explicit reopened/non-fixed finding status', () => {
    const reopenedFindingId = randomUUID();
    const expiredMitigationId = randomUUID();
    const historicalFollowupId = randomUUID();

    // Regression: finding reopened (status='open'), historical verified_fixed follow-up exists,
    // and mitigation expired -> must flag expired_while_unfixed + unpaired_mitigation and set has_blocking_gaps=true!
    const reopenedResult = evaluateMitigationLifecycleAlerts(
      [
        {
          id: expiredMitigationId,
          finding_id: reopenedFindingId,
          provider: 'cloudflare',
          rule_mode: 'enforcing',
          expires_at: new Date(now.getTime() - 6 * HOUR_MS),
          finding_status: 'open',
          finding_severity: 'critical',
        },
      ],
      [
        {
          id: historicalFollowupId,
          finding_id: reopenedFindingId,
          mitigation_id: expiredMitigationId,
          status: 'verified_fixed',
          priority: 'p0_immediate',
          due_at: new Date(now.getTime() - 10 * DAY_MS),
          waf_cleanup_required: true,
          waf_retired_at: null,
        },
      ],
      now
    );

    expect(reopenedResult.has_blocking_gaps).toBe(true);
    expect(reopenedResult.counts.expired_while_unfixed).toBe(1);
    expect(reopenedResult.counts.unpaired_mitigation).toBe(1);
    expect(reopenedResult.counts.waf_cleanup_needed).toBe(0);

    // Same guarantee when finding_status is 'triaged' and follow-up is finding-scoped (mitigation_id=null).
    const triagedFindingId = randomUUID();
    const triagedResult = evaluateMitigationLifecycleAlerts(
      [
        {
          id: randomUUID(),
          finding_id: triagedFindingId,
          provider: 'aws_waf',
          rule_mode: 'enforcing',
          expires_at: new Date(now.getTime() - 2 * HOUR_MS),
          finding_status: 'triaged',
          finding_severity: 'high',
        },
      ],
      [
        {
          id: randomUUID(),
          finding_id: triagedFindingId,
          mitigation_id: null,
          status: 'verified_fixed',
          due_at: new Date(now.getTime() - 5 * DAY_MS),
        },
      ],
      now
    );
    expect(triagedResult.has_blocking_gaps).toBe(true);
    expect(triagedResult.counts.expired_while_unfixed).toBe(1);
    expect(triagedResult.counts.waf_cleanup_needed).toBe(0);

    // When current finding_status is unavailable (null/undefined), a verified_fixed follow-up
    // still infers isFixed and flags waf_cleanup_needed.
    const unknownStatusFindingId = randomUUID();
    const unknownStatusMitId = randomUUID();
    const inferredFixedResult = evaluateMitigationLifecycleAlerts(
      [
        {
          id: unknownStatusMitId,
          finding_id: unknownStatusFindingId,
          provider: 'nginx',
          rule_mode: 'enforcing',
          expires_at: new Date(now.getTime() + 5 * DAY_MS),
          finding_status: null,
        },
      ],
      [
        {
          id: randomUUID(),
          finding_id: unknownStatusFindingId,
          mitigation_id: unknownStatusMitId,
          status: 'verified_fixed',
          due_at: new Date(now.getTime() - 1 * DAY_MS),
        },
      ],
      now
    );
    expect(inferredFixedResult.has_blocking_gaps).toBe(false);
    expect(inferredFixedResult.counts.waf_cleanup_needed).toBe(1);
  });
});

describe('remediation-followups: buildRemediationTicketMarkdown & stack detection', () => {
  it('detects TypeScript/Node, Python, Go, Rust, Terraform/K8s, SQL, and generic stacks deterministically', () => {
    expect(REMEDIATION_TECH_STACKS).toEqual([
      'typescript_node',
      'python',
      'go',
      'rust',
      'terraform_k8s',
      'sql',
      'generic',
    ]);
    expect(detectRemediationTechStack('apps/api/src/routes/orders.ts', 'opengrep:generic')).toBe(
      'typescript_node'
    );
    expect(detectRemediationTechStack(null, 'opengrep:nextjs-middleware-bypass')).toBe(
      'typescript_node'
    );
    expect(detectRemediationTechStack('services/billing/views.py', null)).toBe('python');
    expect(detectRemediationTechStack(null, 'bandit:py-subprocess-shell')).toBe('python');
    expect(detectRemediationTechStack('cmd/gateway/handler.go', null)).toBe('go');
    expect(detectRemediationTechStack(null, 'gosec:go-sql-concat')).toBe('go');
    expect(detectRemediationTechStack('crates/ledger/src/query.rs', null)).toBe('rust');
    expect(detectRemediationTechStack(null, 'clippy:rust-unsafe-block')).toBe('rust');
    expect(detectRemediationTechStack('infra/prod/iam.tf', null)).toBe('terraform_k8s');
    expect(detectRemediationTechStack('charts/panoptes/values.yaml', null)).toBe('terraform_k8s');
    expect(detectRemediationTechStack('deploy/k8s/prod/deployment.yml', null)).toBe(
      'terraform_k8s'
    );
    expect(detectRemediationTechStack('myk8s/prod/deployment.yml', null)).toBe('generic');
    expect(detectRemediationTechStack('services/api/requirements-dev.txt', null)).toBe('python');
    expect(detectRemediationTechStack(null, 'checkov:k8s-pod-security')).toBe('terraform_k8s');
    expect(detectRemediationTechStack(null, 'custom:pod_security')).toBe('terraform_k8s');
    expect(detectRemediationTechStack(null, 'custom:pod/security')).toBe('generic');
    expect(
      detectRemediationTechStack('packages/db/migrations/0088_waf_mitigations.sql', null)
    ).toBe('sql');
    expect(detectRemediationTechStack(null, 'security_monitor:catalog_rls_disabled')).toBe('sql');
    expect(detectRemediationTechStack(null, 'custom:unclassified-rule')).toBe('generic');

    // Linear O(n) path matching guard: long pathological inputs must resolve instantly without ReDoS.
    const pathologicalPath = `k8s/${'a/'.repeat(5_000)}readme.txt`;
    const started = Date.now();
    expect(detectRemediationTechStack(pathologicalPath, null)).toBe('generic');
    expect(Date.now() - started).toBeLessThan(200);
  });

  it('generates deterministic, pure-ASCII Markdown with stack fix steps, WAF-cannot-verify note, and 4-step retirement runbook', () => {
    const input = {
      finding_id: 'fnd-2026-0091',
      rule_id: 'opengrep:ts-sqli-raw-query',
      severity: 'critical' as const,
      asset_key: 'demo/api-service',
      source_file: 'apps/api/src/routes/orders.ts',
      title: untrusted('Parameterize SQL query in GET /api/v1/orders'),
      remediation_kind: 'code_fix' as const,
      priority: 'p0_immediate' as const,
      due_at: new Date('2026-07-01T00:00:00.000Z'),
      tracking_ref: untrusted('https://github.com/northwind-ledger/api-service/issues/812'),
      root_cause_summary: untrusted(
        'Untrusted query parameter sort_by is concatenated directly into SQL statement.'
      ),
      fix_plan: untrusted(
        'Switch to parameterized $1 query bindings and validate sort_by against a static allowlist.'
      ),
      verification_criteria: untrusted(
        'Vitest SQLi regression suite passes and Opengrep reports zero findings.'
      ),
      mitigation: {
        provider: 'fastly' as const,
        rule_name: 'panoptes-temp-fastly-sqli-api-v1-orders',
        rule_mode: 'enforcing' as const,
        target_scope: 'host=api.example.com method=GET path=/api/v1/orders param=sort_by',
        deployed_reference: 'fastly-svc-v42-snippet-100',
        expires_at: new Date('2026-07-08T00:00:00.000Z'),
      },
      target_tracker: 'jira' as const,
    };

    const md1 = buildRemediationTicketMarkdown(input);
    const md2 = buildRemediationTicketMarkdown(input);
    expect(md1).toBe(md2);
    assertPureAscii(md1, 'buildRemediationTicketMarkdown');

    // Mandatory non-negotiable framing & stack guidance.
    expect(md1).toContain('# [Security Remediation] Parameterize SQL query in GET /api/v1/orders');
    expect(md1).toContain('is_remediation: false');
    expect(md1).toContain('TypeScript / Node.js');
    expect(md1).toContain('apps/api/src/routes/orders.ts');
    expect(md1).toContain('zod');
    expect(md1).toContain(
      'temporary WAF/edge rules CANNOT satisfy remediation verification or close this finding'
    );

    // Mitigation context + explicit 4-step Post-Fix WAF Retirement Checklist.
    expect(md1).toContain('## 4. Temporary WAF Mitigation Context & Post-Fix Retirement Runbook');
    expect(md1).toContain('Fastly VCL / Edge');
    expect(md1).toContain('panoptes-temp-fastly-sqli-api-v1-orders');
    expect(md1).toContain('### Post-Fix WAF Retirement Checklist');
    expect(md1).toContain('Verify Root-Cause Fix');
    expect(md1).toContain('Switch WAF Rule to Audit Mode');
    expect(md1).toContain('Confirm Zero Exploitable Hits');
    expect(md1).toContain('Retire Rule in Panoptes & Provider');
  });

  it('scrubs synthetic secrets, handles non-ASCII/control chars, and omits retirement runbook when no WAF mitigation exists', () => {
    const fakeSecrets = [
      ['ghp', 'abcdef1234567890abcdef1234567890abcd'].join('_'),
      ['AKIA', 'IOSFODNN7EXAMPLE'].join(''),
      ['sk', 'live', 'zyxwvutsrqponmlkjihgfedc'].join('_'),
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQ1NiJ9.syntheticpayload999',
      'TopSecretProdPass888',
    ];

    const md = buildRemediationTicketMarkdown({
      covered_finding_ids: ['fnd-101', 'fnd-102'],
      rule_id: 'security_monitor:pg_rls_disabled',
      severity: 'high',
      asset_key: 'public.ledger_entries',
      source_file: 'packages/db/migrations/0088_waf_mitigations_and_remediation_followups.sql',
      title: `Enable RLS \u2014 token ${fakeSecrets[0]} \u2014 key ${fakeSecrets[1]}`,
      remediation_kind: 'config_hardening',
      root_cause_summary: `Leaked dsn=postgres://admin:${fakeSecrets[4]}@db.example.com/ledger Bearer ${fakeSecrets[3]}`,
      fix_plan: `Apply migration without stripe=${fakeSecrets[2]} or unicode \u2603`,
      verification_criteria: 'DB role contract tests confirm RLS enforced.',
      target_tracker: 'github',
    });

    assertPureAscii(md, 'scrubbedTicketMarkdown');
    for (const secret of fakeSecrets) {
      expect(md).not.toContain(secret);
    }
    expect(md).toContain('[REDACTED]');
    expect(md).toContain('SQL / PostgreSQL');
    expect(md).toContain('Row-Level Security');
    expect(md).toContain('Covered Findings (2)');
    expect(md).toContain('fnd-101, fnd-102');
    expect(md).toContain('## 4. Temporary Edge Mitigation Status');
    expect(md).toContain('Post-fix WAF rule retirement is not required');
    expect(md).not.toContain('### Post-Fix WAF Retirement Checklist');
  });

  it('renders language-specific remediation checklists for Python, Go, Rust, Terraform/K8s, and Envoy mitigations', () => {
    const cases = [
      {
        source_file: 'api/orders.py',
        rule_id: 'bandit:py-sqli',
        expectedStack: 'Python',
        expectedHint: 'defusedxml',
      },
      {
        source_file: 'internal/api/orders.go',
        rule_id: 'gosec:go-sqli',
        expectedStack: 'Go',
        expectedHint: 'database/sql',
      },
      {
        source_file: 'src/orders.rs',
        rule_id: 'clippy:rs-sqli',
        expectedStack: 'Rust',
        expectedHint: 'sqlx::query!',
      },
      {
        source_file: 'infra/waf/main.tf',
        rule_id: 'tfsec:aws-iam',
        expectedStack: 'Terraform / Kubernetes',
        expectedHint: 'terraform plan',
      },
    ] as const;

    for (const tc of cases) {
      const md = buildRemediationTicketMarkdown({
        finding_id: `fnd-${tc.expectedStack}`,
        rule_id: tc.rule_id,
        source_file: tc.source_file,
        title: `Remediate ${tc.expectedStack} vulnerability`,
        remediation_kind: 'code_fix',
        root_cause_summary: 'Synthetic root cause summary.',
        fix_plan: 'Synthetic fix plan.',
        verification_criteria: 'Synthetic verification criteria.',
        mitigation: {
          provider: 'envoy',
          rule_name: 'panoptes-temp-envoy-sqli-api',
          rule_mode: 'audit_only',
          ttl_days: 14,
        },
        target_tracker: 'linear',
      });
      assertPureAscii(md, tc.expectedStack);
      expect(md).toContain(tc.expectedStack);
      expect(md).toContain(tc.expectedHint);
      expect(md).toContain('Envoy / Istio Service Mesh');
      expect(md).toContain('Bounded TTL: 14 days');
    }
  });

  it('redacts quoted JSON secret keys, unquoted key-values, and both exact and algorithm-prefixed PEM private keys', () => {
    const jsonPass = ['Northwind', 'JsonPass', '42!'].join('');
    const jsonSecret = ['Northwind', 'JsonSecret', '88!'].join('');
    const jsonApiKey = ['nw', 'api', 'secret', '9911'].join('_');
    const jsonToken = ['nw', 'tok', 'value', '7744'].join('_');
    const plainPass = ['Plain', 'UnquotedPass', '55'].join('');
    const pemBody1 = ['MIIEvQIBADANBgkq', 'SyntheticPkcs8Payload111'].join('');
    const pemBody2 = ['MIIEpAIBAAKCAQEA', 'SyntheticRsaPayload222'].join('');
    const pemBody3 = ['b3BlbnNzaC1rZXkt', 'SyntheticOpenSshPayload333'].join('');

    const pkcs8Pem = [
      ['-----BEGIN ', 'PRIVATE KEY-----'].join(''),
      pemBody1,
      ['-----END ', 'PRIVATE KEY-----'].join(''),
    ].join('\n');
    const rsaPem = [
      ['-----BEGIN ', 'RSA PRIVATE KEY-----'].join(''),
      pemBody2,
      ['-----END ', 'RSA PRIVATE KEY-----'].join(''),
    ].join('\n');
    const opensshPem = [
      ['-----BEGIN ', 'OPENSSH PRIVATE KEY-----'].join(''),
      pemBody3,
      ['-----END ', 'OPENSSH PRIVATE KEY-----'].join(''),
    ].join('\n');

    const jsonBlob = JSON.stringify({
      password: jsonPass,
      secret: jsonSecret,
      api_key: jsonApiKey,
      token: jsonToken,
    });

    const md = buildRemediationTicketMarkdown({
      finding_id: 'fnd-redact-1',
      rule_id: 'opengrep:ts-sqli',
      severity: 'high',
      title: `Redact JSON ${jsonBlob}`,
      remediation_kind: 'code_fix',
      root_cause_summary: `Captured payload ${jsonBlob} and password=${plainPass}\n${pkcs8Pem}`,
      fix_plan: `Remove embedded keys:\n${rsaPem}\n${opensshPem}`,
      verification_criteria: 'Confirm zero secrets remain in logs or tickets.',
    });

    assertPureAscii(md, 'redactedJsonAndPemTicket');
    for (const secret of [
      jsonPass,
      jsonSecret,
      jsonApiKey,
      jsonToken,
      plainPass,
      pemBody1,
      pemBody2,
      pemBody3,
    ]) {
      expect(md).not.toContain(secret);
    }
    expect(md).not.toContain('PRIVATE KEY');
    expect(md).toContain('[REDACTED]');
    expect(md).toContain('password=[REDACTED]');
  });
});

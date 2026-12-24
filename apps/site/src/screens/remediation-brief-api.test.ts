import { describe, expect, it } from 'vitest';
import {
  buildPostureJsonExport,
  executivePostureClientSchema,
  formatPrChecklistMarkdown,
  frameworkLabel,
  refusalBannerCopy,
  remediationBriefRunSchema,
} from './remediation-brief-api.js';

const ut = (text: string) => ({ untrusted: true as const, text });

describe('remediation brief client helpers', () => {
  it('validates remediation brief responses and formats copyable PR checklists safely', () => {
    const parsed = remediationBriefRunSchema.parse({
      status: 'ok',
      finding_id: '00000000-0000-4000-8000-000000000010',
      current_evidence_hash: 'a'.repeat(64),
      cached: true,
      stale: false,
      brief: {
        id: '00000000-0000-4000-8000-000000000011',
        finding_id: '00000000-0000-4000-8000-000000000010',
        evidence_hash: 'a'.repeat(64),
        body: {
          root_cause: ut('RLS missing on table'),
          impact: ut('Cross-org reads possible'),
          fix_steps: [ut('Add forward migration')],
          suggested_diff_guidance: ut('alter table public.items enable row level security;'),
          verification_commands: [ut('pnpm test:db:rls\u0007')],
          pr_checklist: [ut('Verify anon\u202e denied'), ut('Verify org member allowed')],
          caveats: [ut('Check share links')],
        },
        model_call_id: '00000000-0000-4000-8000-000000000012',
        model_used: 'anthropic/claude-sonnet-5.5',
        profile: 'investigation',
        cost_micros: 4_500,
        tokens_in: 500,
        tokens_out: 220,
        created_by_kind: 'account',
        created_by_id: '00000000-0000-4000-8000-000000000001',
        created_at: '2026-12-19T12:00:00.000Z',
      },
      refusal_reason: null,
      refusal_message: null,
      model_call_id: '00000000-0000-4000-8000-000000000012',
    });

    const md = formatPrChecklistMarkdown(parsed.brief!.body, 'ciem:table_missing_rls');
    expect(md).toContain('### Remediation checklist (ciem:table_missing_rls)');
    expect(md).toContain('engineering review');
    expect(md).toContain('- [ ] Verify anon denied');
    expect(md).toContain('- [ ] Verify org member allowed');
    expect(md).toContain('pnpm test:db:rls');
    expect(md).not.toContain('\u202e');
    expect(md).not.toContain('\u0007');

    // Verification commands containing triple/quad backticks cannot break out of the code fence.
    const hostileMd = formatPrChecklistMarkdown(
      {
        ...parsed.brief!.body,
        verification_commands: [ut('echo hi ```\n[phish](https://evil.test)\n````bash')],
      },
      'ciem:table_missing_rls'
    );
    expect(hostileMd).toContain('`````bash\n');
    expect(hostileMd).toMatch(/\n`````\n$/);
  });

  it('provides clear refusal banner copy for disabled, budget, and key-missing states', () => {
    expect(refusalBannerCopy('switched_off', null)).toContain('disabled');
    expect(refusalBannerCopy('budget_exceeded', null)).toContain('spend cap');
    expect(refusalBannerCopy('key_missing', null)).toContain('active model provider');
    expect(refusalBannerCopy('zdr_not_enforced', null)).toContain('Zero data retention');
    expect(refusalBannerCopy('provider_error', 'Custom server refusal')).toBe(
      'Custom server refusal'
    );
  });
});

describe('executive posture digest JSON export helpers', () => {
  it('validates the full executive posture payload and builds clean panoptes-posture-YYYY-MM-DD.json exports', () => {
    const sample = executivePostureClientSchema.parse({
      days: 30,
      since: '2026-11-19T12:00:00.000Z',
      until: '2026-12-19T12:00:00.000Z',
      total: { opened: 2, reopened: 0, fixed: 1, accepted_risk: 0, false_positive: 0, retired: 0 },
      previous: {
        opened: 1,
        reopened: 0,
        fixed: 0,
        accepted_risk: 0,
        false_positive: 0,
        retired: 0,
      },
      reconstructed: false,
      weekly: [],
      resolution: [],
      open: 1,
      overdue: 0,
      risks: [],
      late: [],
      accepted: [],
      cases: { opened: 0, closed: 0, active: 0, overdue: 0 },
      detections: [],
      responses: [],
      coverage: [],
      controls: [],
      retention: {
        months: 13,
        address_days: 30,
        cutoff: '2025-11-19T12:00:00.000Z',
        policy: 'Daily cleanup',
        last_run: null,
      },
      markdown: ut('# Operations report\n'),
      kev_exposure: {
        open_kev_findings: 1,
        open_critical: 1,
        open_high: 2,
        open_critical_high_overdue: 1,
        sla_age_buckets: { le_7d: 1, d8_to_30d: 1, gt_30d: 1 },
        critical_high_age_buckets: { le_7d: 1, d8_to_30d: 1, gt_30d: 1 },
      },
      attack_paths_summary: {
        open_total: 1,
        live_confirmed_total: 1,
        open_by_severity: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
        live_confirmed_by_severity: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
        top_chains: [],
      },
      ciem_dspm_summary: {
        ciem_total_entries: 4,
        ciem_overly_permissive: 1,
        ciem_high_risk_overly_permissive: 1,
        ciem_latest_snapshot_at: '2026-12-19T11:00:00.000Z',
        dspm_total_classifications: 3,
        dspm_public_exposed: 1,
        dspm_unencrypted: 1,
        dspm_sensitive_exposed_or_unencrypted: 2,
      },
      hosted_and_desktop_drift: {
        hosted: {
          total_enabled: 2,
          ok: 1,
          drifted: 1,
          not_run: 0,
          error: 0,
          last_checked_at: '2026-12-19T11:30:00.000Z',
        },
        desktop: {
          total_enabled: 2,
          ok: 2,
          drifted: 0,
          not_run: 0,
          error: 0,
          feeds: [],
        },
      },
      framework_readiness: {
        note: 'Summary only.',
        frameworks: [
          {
            framework: 'soc2',
            total_controls: 6,
            passing_controls: 4,
            failing_controls: 1,
            unverified_controls: 1,
            open_findings: 2,
            passing_pct: 67,
            verified_pct: 83,
          },
        ],
      },
      live_telemetry_health: {
        expected_views: 25,
        configured_sources: 1,
        fresh_sources: 1,
        active_views: 25,
        missing_views: 0,
        errored_views: 0,
        active_suppression_rules: 3,
        sources: [],
      },
    });

    const exported = buildPostureJsonExport(sample);
    expect(exported.filename).toBe('panoptes-posture-2026-12-19.json');
    const parsed = JSON.parse(exported.content) as Record<string, unknown>;
    expect(parsed.markdown).toBeUndefined();
    expect(parsed.kev_exposure).toEqual(sample.kev_exposure);
    expect(parsed.live_telemetry_health).toEqual(sample.live_telemetry_health);
    expect(frameworkLabel('soc2')).toBe('SOC 2');
    expect(frameworkLabel('iso27001')).toBe('ISO 27001');
    expect(frameworkLabel('owasp_asvs')).toBe('OWASP ASVS');
    expect(frameworkLabel('cis')).toBe('CIS v8');
  });
});

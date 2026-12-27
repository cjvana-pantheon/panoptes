import { describe, expect, it } from 'vitest';
import { jiraFieldMappingSchema } from './ticketing-fields.js';
import {
  type ItemEvidence,
  TICKET_FINDINGS_MAX,
  type TicketingFinding,
  type TicketingPlan,
  type TicketingPolicySettings,
  type TrackedItem,
  type TrackedLink,
  evaluateItem,
  mergeFindingCopies,
  planTicketing,
  skipReason,
  ticketGroup,
  ticketMarker,
} from './ticketing-plan.js';

const NOW = new Date('2026-12-05T12:00:00Z');
const daysAgo = (days: number) => new Date(NOW.getTime() - days * 86_400_000);
const HASH = 'a'.repeat(64);

const policy = (over: Partial<TicketingPolicySettings> = {}): TicketingPolicySettings => ({
  grouping_mode: 'per_resource_severity_date',
  min_severity: 'medium',
  kev_bypasses_min_severity: true,
  require_fix_available: true,
  bypass_fix_gate_for_kev: true,
  skip_p2_not_exploitable: true,
  honor_vex_not_affected: false,
  allow_lower_only_writeback: true,
  auto_close_resolved: true,
  reopen_window_days: 7,
  exclude_path_globs: [],
  field_mapping: jiraFieldMappingSchema.parse({
    severity_field_id: 'customfield_10001',
    severity_options: {
      critical: { value: 'Highest' },
      high: { value: 'High' },
      medium: { value: 'Medium' },
      low: { value: 'Low' },
      info: { value: 'Lowest' },
    },
    kev_field_id: 'customfield_10002',
    kev_options: { yes: { value: 'Yes' }, no: { value: 'No' } },
  }),
  ...over,
});

const finding = (over: Partial<TicketingFinding> = {}): TicketingFinding => ({
  vuln_id: 'CVE-2026-90001',
  vulnerability_ids: [over.vuln_id ?? 'CVE-2026-90001'],
  claimed_as: [over.vuln_id ?? 'CVE-2026-90001'],
  cloud_resource_id: 'host-1',
  resource_uid: '//compute.example.com/instances/app-01',
  resource_name: 'app-01',
  resource_group: 'edge',
  cloud_project: 'acme-prod',
  owner_team: 'platform',
  trust_level: 'tl2',
  exposure: 'private',
  software_ids: ['soft-1'],
  package_name: 'openssl',
  installed_versions: ['3.0.1'],
  fixed_versions: ['3.0.9'],
  fixed_os_builds: [],
  source_layer: 'os_package',
  location_path: '',
  original_severity: 'high',
  effective_severity: over.original_severity === undefined ? 'high' : over.original_severity,
  kev_state: 'not_listed',
  urgent_sla: false,
  risk_score: 3.2,
  lowers_to: null,
  not_exploitable: false,
  os_build_verdict: 'unknown',
  os_build_fix_aged: false,
  vex_not_affected: false,
  first_detected_at: daysAgo(4),
  snapshot_at: daysAgo(0),
  ...over,
});

const groupOf = (value: TicketingFinding, mode = policy().grouping_mode) =>
  ticketGroup(
    mode,
    value,
    value.original_severity!,
    value.first_detected_at.toISOString().slice(0, 10)
  );

const link = (over: Partial<TrackedLink> = {}): TrackedLink => ({
  id: 'link-1',
  group_key: groupOf(finding()).key,
  group_label: groupOf(finding()).label,
  part_index: 1,
  marker: ticketMarker('policy-1', groupOf(finding()).key, 1),
  state: 'open',
  external_issue_key: 'SEC-100',
  original_severity: 'high',
  synced_severity: 'high',
  kev_flagged: false,
  manual_override_fields: [],
  content_hash: HASH,
  attachment_hash: HASH,
  excepted: false,
  elsewhere: false,
  closed_at: null,
  refused_at: null,
  ...over,
});

const item = (
  over: Partial<TrackedItem> = {},
  from: TicketingFinding = finding()
): TrackedItem => ({
  id: 'item-1',
  link_id: 'link-1',
  vuln_id: from.vuln_id,
  claimed_as: from.claimed_as,
  cloud_resource_id: from.cloud_resource_id,
  resource_uid: from.resource_uid,
  resource_name: from.resource_name,
  owner_team: from.owner_team,
  software_ids: from.software_ids,
  package_name: from.package_name,
  installed_versions: from.installed_versions,
  fixed_versions: from.fixed_versions,
  fixed_os_builds: from.fixed_os_builds,
  source_layer: from.source_layer,
  location_path: from.location_path,
  original_severity: from.original_severity!,
  effective_severity: from.effective_severity,
  kev_state: from.kev_state,
  first_detected: from.first_detected_at.toISOString().slice(0, 10),
  affected_at: daysAgo(1),
  state: 'open',
  state_reason: 'affected',
  state_changed_at: daysAgo(4),
  listed: true,
  ...over,
});

const evidence = (over: Partial<ItemEvidence> = {}): ItemEvidence => ({
  resource: 'live',
  snapshot_at: daysAgo(0),
  hidden: null,
  copies: [],
  ...over,
});

function plan(input: {
  policy?: Partial<TicketingPolicySettings>;
  links?: TrackedLink[];
  items?: TrackedItem[];
  findings?: TicketingFinding[];
  evidence?: Record<string, ItemEvidence>;
}): TicketingPlan {
  return planTicketing({
    policy: policy(input.policy),
    links: input.links ?? [],
    items: input.items ?? [],
    findings: input.findings ?? [],
    evidence: new Map(Object.entries(input.evidence ?? {})),
    now: NOW,
  });
}
const only = (result: TicketingPlan) => {
  expect(result.tickets).toHaveLength(1);
  return result.tickets[0]!;
};

describe('what the policy wants a ticket for', () => {
  it('names one reason per gate, and lets KEV past a floor only while the policy says so', () => {
    const cases: [Partial<TicketingFinding>, Partial<TicketingPolicySettings>, string | null][] = [
      [{}, {}, null],
      [{ os_build_verdict: 'fixed' }, {}, 'fixed_build'],
      [{ location_path: '/srv/site/app/x' }, { exclude_path_globs: ['*/app/*'] }, 'excluded_path'],
      [{ vex_not_affected: true }, {}, null],
      [{ vex_not_affected: true }, { honor_vex_not_affected: true }, 'vex_not_affected'],
      [{ not_exploitable: true }, {}, 'not_exploitable'],
      [{ not_exploitable: true, kev_state: 'listed' }, {}, null],
      [{ not_exploitable: true }, { skip_p2_not_exploitable: false }, null],
      [{ fixed_versions: [] }, {}, 'no_fix_available'],
      [{ fixed_versions: [], fixed_os_builds: ['125.1.2.3'] }, {}, null],
      [{ fixed_versions: [], kev_state: 'listed' }, {}, null],
      [
        { fixed_versions: [], kev_state: 'listed' },
        { bypass_fix_gate_for_kev: false },
        'no_fix_available',
      ],
      [{ original_severity: null, effective_severity: null }, {}, 'severity_unknown'],
      [{ original_severity: 'low' }, {}, 'below_min_severity'],
      [{ effective_severity: 'low' }, {}, 'below_min_severity'],
      [{ original_severity: 'info', kev_state: 'listed' }, { min_severity: 'critical' }, null],
      [
        { original_severity: 'info', kev_state: 'listed' },
        { min_severity: 'critical', kev_bypasses_min_severity: false },
        'below_min_severity',
      ],
    ];
    for (const [fields, settings, expected] of cases) {
      expect(skipReason(finding(fields), policy(settings)), JSON.stringify(fields)).toBe(expected);
    }
  });

  it('counts a package with two versions at one path once, and trusts the weaker proof', () => {
    const [merged, ...rest] = mergeFindingCopies([
      finding({
        os_build_verdict: 'fixed',
        not_exploitable: true,
        effective_severity: 'low',
        lowers_to: 'low',
      }),
      finding({ software_ids: ['soft-2'], installed_versions: ['3.0.2'] }),
    ]);
    expect(rest).toEqual([]);
    expect(merged).toMatchObject({
      software_ids: ['soft-1', 'soft-2'],
      installed_versions: ['3.0.1', '3.0.2'],
      os_build_verdict: 'unknown',
      not_exploitable: false,
      effective_severity: 'high',
      lowers_to: 'high',
    });
  });
});

describe('grouping', () => {
  it('keys on the resource group, the original severity and the first day', () => {
    const base = groupOf(finding());
    expect(base.label).toBe('High vulnerabilities on acme-prod / edge, first detected 2026-12-01');
    // Another host, package or vulnerability of the group shares the ticket. A rating does not count.
    for (const same of [
      { cloud_resource_id: 'host-2', resource_name: 'app-02' },
      { vuln_id: 'CVE-2026-90002' },
      { effective_severity: 'low' as const },
      { owner_team: 'payments' },
    ]) {
      expect(groupOf(finding(same)).key).toBe(base.key);
    }
    for (const other of [
      { resource_group: 'core' },
      { cloud_project: 'acme-dev' },
      { original_severity: 'critical' as const },
      { first_detected_at: daysAgo(3) },
      { resource_group: null },
    ]) {
      expect(groupOf(finding(other)).key).not.toBe(base.key);
    }
  });

  it('never joins two owners whose names only read alike', () => {
    const owner = (owner_team: string | null, package_name: string) =>
      groupOf(finding({ owner_team, package_name }), 'per_owner_remediation_unit').key;
    expect(owner('pay::api', 'core')).not.toBe(owner('pay', 'api::core'));
    expect(owner(null, 'core')).not.toBe(owner('unowned', 'core'));
  });

  it('gives long names different one-line summaries', () => {
    const long = 'n'.repeat(290);
    const labels = ['a', 'b'].map(
      (end) =>
        groupOf(
          finding({ resource_group: null, cloud_resource_id: end, resource_name: long + end })
        ).label
    );
    expect(new Set(labels).size).toBe(2);
    for (const label of labels) expect(label.length).toBeLessThanOrEqual(220);
    expect(groupOf(finding({ resource_group: 'a\nb\u202ec' })).label).not.toMatch(/\p{C}/u);
  });
});

describe('when a tracked finding is resolved', () => {
  const judge = (over: {
    item?: Partial<TrackedItem>;
    finding?: Partial<TicketingFinding>;
    moved?: boolean;
    evidence?: Partial<ItemEvidence>;
  }) => {
    const found = over.finding === undefined ? null : finding(over.finding);
    const verdict = evaluateItem({
      item: item(over.item),
      finding: found,
      skipped: found === null ? null : skipReason(found, policy()),
      moved: over.moved ?? false,
      evidence: evidence(over.evidence),
      now: NOW,
    });
    return `${verdict.state}: ${verdict.reason}`;
  };
  const copy = (over: object = {}) => ({
    software_id: 'soft-2',
    version: '3.0.9',
    checked: true,
    claimed: false,
    ...over,
  });

  it('needs a complete, recent list newer than the one that showed it', () => {
    expect(judge({})).toBe('resolved: package_removed');
    expect(judge({ evidence: { snapshot_at: null } })).toBe('open: not_confirmed');
    expect(judge({ evidence: { snapshot_at: daysAgo(1) } })).toBe('open: not_confirmed');
    expect(
      judge({ item: { affected_at: daysAgo(9) }, evidence: { snapshot_at: daysAgo(4) } })
    ).toBe('open: not_confirmed');
    expect(judge({ evidence: { resource: 'unknown' } })).toBe('open: not_confirmed');
  });

  it('needs the new version to be checked, even when it is one that someone calls fixed', () => {
    expect(judge({ evidence: { copies: [copy()] } })).toBe('resolved: version_changed');
    expect(judge({ evidence: { copies: [copy({ checked: false })] } })).toBe('open: not_checked');
    expect(judge({ evidence: { copies: [copy({ checked: false, version: '3.0.4' })] } })).toBe(
      'open: not_checked'
    );
    expect(
      judge({ evidence: { copies: [copy(), copy({ checked: false, version: '3.0.4' })] } })
    ).toBe('open: not_checked');
  });

  it('keeps a withdrawn claim, a hidden resource and a filtered finding unresolved', () => {
    expect(judge({ evidence: { copies: [copy({ software_id: 'soft-1' })] } })).toBe(
      'withdrawn_claim: claim_withdrawn'
    );
    expect(judge({ evidence: { hidden: 'sandbox', copies: [copy({ claimed: true })] } })).toBe(
      'filtered_by_policy: sandbox'
    );
    expect(judge({ finding: { fixed_versions: [] } })).toBe('filtered_by_policy: no_fix_available');
    expect(judge({ finding: {}, moved: true })).toBe('moved: group_changed');
    expect(judge({ finding: {} })).toBe('open: affected');
  });

  it('resolves on a build the host reports, and keeps that when the report gets old', () => {
    expect(judge({ finding: { os_build_verdict: 'fixed' } })).toBe('resolved: os_build_fixed');
    const fixed = { state: 'resolved', state_reason: 'os_build_fixed' } as const;
    expect(judge({ item: fixed, finding: { os_build_fix_aged: true } })).toBe(
      'resolved: os_build_fixed'
    );
    // Reinstalled on another milestone, where nothing says that the build has the fix.
    expect(judge({ item: fixed, finding: { os_build_verdict: 'unknown' } })).toBe('open: affected');
    expect(judge({ item: fixed, finding: { os_build_verdict: 'vulnerable' } })).toBe(
      'open: affected'
    );
  });

  it('keeps a resolved finding resolved without new evidence, but not a resource that came back', () => {
    const fixed = { state: 'resolved', state_reason: 'package_removed' } as const;
    expect(judge({ item: fixed, evidence: { snapshot_at: null } })).toBe(
      'resolved: package_removed'
    );
    expect(judge({ item: fixed, finding: {} })).toBe('open: affected');
    expect(judge({ evidence: { resource: 'retired', snapshot_at: null } })).toBe(
      'resource_retired: resource_retired'
    );
    const retired = { state: 'resource_retired', state_reason: 'resource_retired' } as const;
    expect(judge({ item: retired, evidence: { resource: 'unknown' } })).toBe(
      'resource_retired: resource_retired'
    );
    expect(judge({ item: retired, evidence: { snapshot_at: null } })).toBe('open: not_confirmed');
  });
});

describe('what a run does with the tickets', () => {
  it('opens one ticket per group, worst first, and counts what it leaves out', () => {
    const result = plan({
      findings: [
        finding(),
        finding({ cloud_resource_id: 'host-2', resource_name: 'app-02' }),
        finding({ vuln_id: 'CVE-2026-90002', original_severity: 'critical' }),
        finding({ vuln_id: 'CVE-2026-90003', original_severity: 'medium', kev_state: 'listed' }),
        finding({ vuln_id: 'CVE-2026-90004', original_severity: 'low' }),
        finding({ vuln_id: 'CVE-2026-90005', original_severity: null, effective_severity: null }),
      ],
    });
    expect(result.creates.map((c) => [c.severity, c.part_index, c.added.length])).toEqual([
      ['medium', 1, 1],
      ['critical', 1, 1],
      ['high', 1, 2],
    ]);
    expect(result.skipped).toEqual({ below_min_severity: 1, severity_unknown: 1 });
    expect(result.finding_count).toBe(6);
  });

  it('changes nothing when the inventory has not changed', () => {
    const work = only(plan({ links: [link()], items: [item()], findings: [finding()] }));
    expect(work).toMatchObject({ action: 'none', severity: null, raise_kev: false, added: [] });
  });

  it('keeps a finding on its ticket when its rating, owner, group or the policy changes', () => {
    const changes: [Partial<TicketingFinding>, Partial<TicketingPolicySettings>][] = [
      [{ effective_severity: 'medium' }, {}],
      [{ effective_severity: 'low', not_exploitable: true }, {}],
      [{ original_severity: 'critical' }, {}],
      [{ owner_team: 'payments', resource_group: 'core' }, {}],
      [{ fixed_versions: [] }, {}],
      [{ vex_not_affected: true }, { honor_vex_not_affected: true }],
      [{}, { min_severity: 'critical' }],
      [{}, { grouping_mode: 'per_finding' }],
      [{ location_path: '' }, { exclude_path_globs: ['*'] }],
    ];
    for (const [fields, settings] of changes) {
      const result = plan({
        policy: settings,
        links: [link()],
        items: [item()],
        findings: [finding(fields)],
      });
      expect(result.creates, JSON.stringify([fields, settings])).toEqual([]);
      expect(only(result).tracked).toHaveLength(1);
      expect(only(result).action).toBe('none');
    }
  });

  it('closes only when every finding is resolved, whatever a rating or exception says', () => {
    const two = [item(), item({ id: 'item-2', vuln_id: 'CVE-2026-90002' })];
    const gone = { 'item-1': evidence(), 'item-2': evidence() };
    const close = plan({ links: [link()], items: two, evidence: gone });
    expect(only(close).action).toBe('close');
    expect(
      only(plan({ links: [link({ excepted: true })], items: two, evidence: gone })).action
    ).toBe('close');
    expect(
      only(
        plan({
          policy: { auto_close_resolved: false },
          links: [link()],
          items: two,
          evidence: gone,
        })
      ).action
    ).toBe('none');
    const half = { 'item-1': evidence(), 'item-2': evidence({ snapshot_at: null }) };
    expect(only(plan({ links: [link()], items: two, evidence: half })).action).toBe('none');
    // Nothing at all came back for the resource.
    expect(only(plan({ links: [link()], items: two })).action).toBe('none');
  });

  it('only lowers a severity, and not past a person, an exception or an unknown value', () => {
    const lowered = (
      over: Partial<TrackedLink>,
      effective: TicketingFinding['effective_severity'],
      settings: Partial<TicketingPolicySettings> = {}
    ) =>
      only(
        plan({
          policy: settings,
          links: [link(over)],
          items: [item()],
          findings: [finding({ effective_severity: effective, lowers_to: effective })],
        })
      ).severity;
    expect(lowered({}, 'medium')).toBe('medium');
    expect(lowered({ synced_severity: 'medium' }, 'high')).toBeNull();
    expect(lowered({ synced_severity: 'medium' }, 'medium')).toBeNull();
    expect(lowered({ synced_severity: null }, 'medium')).toBeNull();
    expect(lowered({}, null)).toBeNull();
    expect(lowered({ excepted: true }, 'medium')).toBeNull();
    expect(lowered({ manual_override_fields: ['customfield_10001'] }, 'medium')).toBeNull();
    expect(lowered({}, 'medium', { allow_lower_only_writeback: false })).toBeNull();
    expect(lowered({ state: 'closed_manual', closed_at: daysAgo(1) }, 'medium')).toBeNull();
    // Jira shows both levels as the same option, so there is nothing to change.
    const shared = structuredClone(policy().field_mapping);
    shared.severity_options!.medium = shared.severity_options!.high;
    expect(lowered({}, 'medium', { field_mapping: shared })).toBeNull();
  });

  it('lowers only for a rating or the running build, not when a scanner lowers its own claim', () => {
    const claimed = finding({ original_severity: 'low', effective_severity: 'low' });
    const work = only(plan({ links: [link()], items: [item()], findings: [claimed] }));
    expect(work.severity).toBeNull();
    expect(work.tracked[0]!.after.effective_severity).toBe('high');
    for (const claim of ['high', 'medium', 'low'] as const) {
      const rated = finding({
        original_severity: claim,
        effective_severity: claim === 'low' ? 'low' : 'medium',
        lowers_to: 'medium',
        not_exploitable: true,
        kev_state: 'listed',
      });
      expect(
        only(plan({ links: [link()], items: [item()], findings: [rated] })).severity,
        claim
      ).toBe('medium');
    }
  });

  it('asks for a person when a finding gets worse than Jira shows', () => {
    const raised = (over: Partial<TrackedLink>, level: 'critical' | 'high' = 'critical') =>
      only(
        plan({
          links: [link(over)],
          items: [item()],
          findings: [finding({ original_severity: level })],
        })
      );
    expect(raised({})).toMatchObject({ raised: 'critical', severity: null, action: 'none' });
    expect(raised({}, 'high').raised).toBeNull();
    // Jira never showed a level, a person chose the one it shows, or the risk was accepted.
    expect(raised({ synced_severity: null }).raised).toBeNull();
    expect(raised({ manual_override_fields: ['customfield_10001'] }).raised).toBeNull();
    expect(raised({ excepted: true }).raised).toBeNull();
    expect(raised({ state: 'closed_manual', closed_at: daysAgo(1) }).raised).toBeNull();
  });

  it('raises the KEV field once, unless a person changed it', () => {
    const raised = (over: Partial<TrackedLink>) =>
      only(
        plan({
          links: [link(over)],
          items: [item()],
          findings: [finding({ kev_state: 'listed' })],
        })
      ).raise_kev;
    expect(raised({})).toBe(true);
    expect(raised({ kev_flagged: true })).toBe(false);
    expect(raised({ manual_override_fields: ['customfield_10002'] })).toBe(false);
  });

  it('adds a new finding of the group to its open ticket, or to another part when it would not fit', () => {
    const second = finding({ vuln_id: 'CVE-2026-90002' });
    const joined = plan({ links: [link()], items: [item()], findings: [finding(), second] });
    expect(joined.creates).toEqual([]);
    expect(only(joined).added.map(({ item: added }) => added.vuln_id)).toEqual(['CVE-2026-90002']);

    // A ticket lowered to medium would hide a new high one. An excepted ticket would silence it.
    for (const over of [{ synced_severity: 'medium' as const }, { excepted: true }]) {
      const apart = plan({
        links: [link(over)],
        items: [item({ effective_severity: 'medium' })],
        findings: [finding({ effective_severity: 'medium' }), second],
      });
      expect(only(apart).added).toEqual([]);
      expect(apart.creates.map((c) => [c.part_index, c.severity])).toEqual([[2, 'high']]);
    }
  });

  it('starts another part at the finding limit without moving anything', () => {
    const many = Array.from({ length: TICKET_FINDINGS_MAX + 1 }, (_, index) =>
      finding({ vuln_id: `CVE-2026-${10_000 + index}` })
    );
    expect(plan({ findings: many }).creates.map((c) => [c.part_index, c.added.length])).toEqual([
      [1, TICKET_FINDINGS_MAX],
      [2, 1],
    ]);
  });

  it('reopens its own close inside the window and opens a new ticket after it', () => {
    const fixed = item({
      state: 'resolved',
      state_reason: 'package_removed',
      state_changed_at: daysAgo(2),
    });
    const closed = (days: number) =>
      plan({
        links: [link({ state: 'closed_by_automation', closed_at: daysAgo(days) })],
        items: [fixed],
        findings: [finding()],
      });
    expect(only(closed(6)).action).toBe('reopen');
    expect(closed(6).creates).toEqual([]);

    const late = closed(8);
    expect(late.tickets).toEqual([]);
    expect(late.superseded).toEqual([]);
    expect(late.creates[0]!.added[0]!.replaces).toBe('item-1');
    // Its first day on the new ticket is not before 2026-11-27, when the old one was closed.
    expect(late.creates.map((c) => c.added[0]!.item.first_detected)).toEqual(['2026-12-01']);
  });

  it('leaves a ticket a person closed alone, and opens a new one only for what was fixed and came back', () => {
    const closed = link({ state: 'closed_manual', closed_at: daysAgo(1) });
    const kept = plan({ links: [closed], items: [item()], findings: [finding()] });
    expect(kept.creates).toEqual([]);
    expect(only(kept).action).toBe('none');

    const back = plan({
      links: [closed],
      items: [item({ state: 'resolved', state_reason: 'version_changed' })],
      findings: [finding()],
    });
    expect(back.creates).toHaveLength(1);

    const another = plan({
      links: [closed],
      items: [item()],
      findings: [finding(), finding({ vuln_id: 'CVE-2026-90002' })],
    });
    expect(another.creates.map((c) => [c.part_index, c.added.length])).toEqual([[2, 1]]);
  });

  it('never creates again while an earlier create is unanswered, and retries one Jira refused', () => {
    for (const state of ['creating', 'create_unknown', 'missing'] as const) {
      const result = plan({
        links: [link({ state, external_issue_key: null })],
        items: [item()],
        findings: [finding()],
      });
      expect(result.creates, state).toEqual([]);
      expect(only(result).action, state).toBe('none');
    }
    const failed = link({ state: 'create_failed', external_issue_key: null });
    const retry = plan({ links: [failed], items: [item()], findings: [finding()] });
    expect(retry.creates).toMatchObject([{ link: { id: 'link-1' }, part_index: 1 }]);
    const dropped = plan({
      links: [failed],
      items: [item()],
      findings: [finding({ fixed_versions: [] })],
    });
    expect([dropped.creates, dropped.superseded]).toEqual([[], ['item-1']]);
  });

  it('tries the creates Jira refused last, the longest ago first', () => {
    const hosts = ['aa', 'ab', 'zz'].map((group) =>
      finding({ cloud_resource_id: group, resource_group: group, original_severity: 'critical' })
    );
    const refused = hosts.slice(0, 2).map((found, index) =>
      link({
        id: `link-${index}`,
        state: 'create_failed',
        external_issue_key: null,
        group_key: groupOf(found).key,
        group_label: groupOf(found).label,
        refused_at: daysAgo(index),
      })
    );
    const result = plan({
      links: refused,
      items: hosts
        .slice(0, 2)
        .map((found, index) => item({ id: `item-${index}`, link_id: `link-${index}` }, found)),
      findings: hosts,
    });
    expect(result.creates.map(({ label }) => label.split(' / ')[1]!.slice(0, 2))).toEqual([
      'zz',
      'ab',
      'aa',
    ]);
  });

  it('counts two spellings of one package once, and keeps the finding on its ticket', () => {
    const spelled = (name: string, software: string) =>
      finding({ package_name: name, software_ids: [software], installed_versions: ['5.1'] });
    const both = [spelled('pyyaml', 'soft-2'), spelled('PyYAML', 'soft-1')];
    const merged = mergeFindingCopies(both);
    expect(merged).toMatchObject([{ package_name: 'PyYAML', software_ids: ['soft-1', 'soft-2'] }]);
    expect(mergeFindingCopies(both.toReversed())).toEqual(merged);
    for (const mode of ['per_finding', 'per_owner_remediation_unit'] as const) {
      expect(groupOf(both[0]!, mode).key).toBe(groupOf(both[1]!, mode).key);
    }
  });

  it('keeps an aged fix only when every copy of the package has one', () => {
    const copy = (over: Partial<TicketingFinding>) =>
      finding({ source_layer: 'kernel', package_name: 'linux', ...over });
    const aged = copy({ os_build_fix_aged: true });
    const merged = (other: Partial<TicketingFinding>) =>
      mergeFindingCopies([aged, copy({ software_ids: ['soft-2'], ...other })])[0]!
        .os_build_fix_aged;
    expect(merged({ os_build_fix_aged: true })).toBe(true);
    expect(merged({ os_build_verdict: 'fixed' })).toBe(true);
    expect(merged({ os_build_verdict: 'unknown' })).toBe(false);
  });

  it('says why a finding that came back is left out, instead of calling it fixed', () => {
    const fixed = item({ state: 'resolved', state_reason: 'package_removed' });
    const back = (state: 'closed_by_automation' | 'closed_manual') =>
      only(
        plan({
          links: [link({ state, closed_at: daysAgo(1) })],
          items: [fixed],
          findings: [finding({ original_severity: 'low' })],
        })
      ).tracked[0]!.after;
    for (const state of ['closed_by_automation', 'closed_manual'] as const) {
      expect(back(state), state).toMatchObject({
        state: 'filtered_by_policy',
        state_reason: 'below_min_severity',
      });
    }
  });

  it('follows a finding through a renamed package and another id of the same vulnerability', () => {
    const renamed = plan({
      links: [link()],
      items: [item()],
      findings: [finding({ package_name: 'openssl-libs' })],
    });
    expect(renamed.creates).toEqual([]);
    const advisory = 'GHSA-2345-6789-cfgh';
    const aliased = plan({
      links: [link()],
      items: [item({ vuln_id: advisory, claimed_as: [advisory] })],
      findings: [finding({ vulnerability_ids: ['CVE-2026-90001', advisory] })],
    });
    expect(aliased.creates).toEqual([]);
    expect(only(aliased).tracked[0]!.after.vuln_id).toBe(advisory);
  });

  it('leaves what it does not know out of the facts, and never says No for it', () => {
    const facts = (...findings: TicketingFinding[]) => plan({ findings }).creates[0]!.facts;
    expect(facts(finding())).toMatchObject({ kev: 'no', public_facing: 'no', urgent_sla: 'no' });
    expect(
      facts(finding({ kev_state: 'unknown', exposure: 'unknown', trust_level: null }))
    ).toMatchObject({
      kev: 'unknown',
      public_facing: 'unknown',
      urgent_sla: 'unknown',
      trust_level: null,
    });
    const other = { cloud_resource_id: 'host-2' };
    expect(facts(finding(), finding({ ...other, trust_level: null })).trust_level).toBeNull();
    expect(
      facts(finding({ trust_level: 'tl1' }), finding({ ...other, trust_level: null })).trust_level
    ).toBe('tl1');
  });
});

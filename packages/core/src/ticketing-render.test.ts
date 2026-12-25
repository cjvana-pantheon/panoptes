import { describe, expect, it } from 'vitest';
import { plannedRunActions, planTicketingWork } from './ticketing-actions.js';
import { jiraFieldMappingSchema } from './ticketing-fields.js';
import {
  type TicketItem,
  type TicketingPlan,
  type TrackedLink,
  plainLine,
} from './ticketing-plan.js';
import {
  JIRA_DESCRIPTION_MAX_CHARS,
  JIRA_DOCUMENT_MAX_CHARS,
  canonicalHash,
  csvCell,
  describesFinding,
  isCutShort,
  plainText,
  plainTextLength,
  renderAddedComment,
  renderCsv,
  renderDescription,
  ticketSummary,
} from './ticketing-render.js';

const item = (over: Partial<TicketItem> = {}): TicketItem => ({
  vuln_id: 'CVE-2026-90001',
  claimed_as: ['CVE-2026-90001'],
  cloud_resource_id: 'host-1',
  resource_uid: '//compute.example.com/instances/app-01',
  resource_name: 'app-01',
  owner_team: 'platform',
  software_ids: ['soft-1'],
  package_name: 'openssl',
  installed_versions: ['3.0.1'],
  fixed_versions: ['3.0.9'],
  fixed_os_builds: [],
  source_layer: 'os_package',
  location_path: '/usr/lib/ssl',
  original_severity: 'high',
  effective_severity: 'high',
  kev_state: 'not_listed',
  first_detected: '2026-12-01',
  affected_at: new Date('2026-12-05T00:00:00Z'),
  state: 'open',
  state_reason: 'affected',
  ...over,
});
const describeItems = (items: TicketItem[], maxChars = JIRA_DESCRIPTION_MAX_CHARS) =>
  renderDescription({ items, deskUrl: 'https://desk.example.com/cloud-posture', maxChars });

describe('the ticket text', () => {
  it('says what to upgrade, where, since when, and links to the desk', () => {
    const text = plainText(
      describeItems([item({ effective_severity: 'medium', kev_state: 'listed' })])
    );
    expect(text.split('\n')).toEqual([
      'Panoptes tracks 1 finding on this ticket. 1 not fixed yet.',
      'Owner: platform',
      'Open the inventory in Panoptes',
      '- CVE-2026-90001 (High, rated Medium here, known exploited): openssl 3.0.1, fixed in 3.0.9, ' +
        'on app-01 at /usr/lib/ssl (os package), first detected 2026-12-01',
    ]);
    expect(JSON.stringify(describeItems([item()]))).toContain(
      '"href":"https://desk.example.com/cloud-posture"'
    );
  });

  it('puts unresolved findings first and says why the others are not', () => {
    const lines = plainText(
      describeItems([
        item({ vuln_id: 'CVE-2026-90002', state: 'resolved', state_reason: 'package_removed' }),
        item({
          vuln_id: 'CVE-2026-90003',
          state: 'withdrawn_claim',
          state_reason: 'claim_withdrawn',
        }),
        item({ vuln_id: 'CVE-2026-90004', state: 'filtered_by_policy', state_reason: 'sandbox' }),
      ])
    ).split('\n');
    expect(lines[0]).toContain('3 findings on this ticket. 2 not fixed yet.');
    expect(lines.slice(3).map((line) => line.slice(line.indexOf('[')))).toEqual([
      '[no longer reported, but the same version is still installed]',
      '[left out by the policy: sandbox]',
      '[fixed: the package is gone]',
    ]);
  });

  it('stays under both limits with long and escaped text, and points at the CSV for the rest', () => {
    for (const path of ['/srv/data/'.repeat(30), '"\\'.repeat(200), '\u6f22'.repeat(300)]) {
      const items = Array.from({ length: 600 }, (_, index) =>
        item({ vuln_id: `CVE-2026-${10_000 + index}`, location_path: path })
      );
      for (const max of [4_000, JIRA_DESCRIPTION_MAX_CHARS]) {
        const document = describeItems(items, max);
        expect(plainTextLength(document)).toBeLessThanOrEqual(max);
        expect(JSON.stringify(document).length).toBeLessThanOrEqual(JIRA_DOCUMENT_MAX_CHARS);
        const shown = document.content.length - 4;
        expect(shown).toBeGreaterThan(0);
        expect(plainText(document)).toContain(
          `${600 - shown} more in the attached CSV, which has every finding.`
        );
        expect(isCutShort(plainText(document).split('\n'))).toBe(true);
      }
      expect(renderCsv(items).split('\r\n')).toHaveLength(602);
    }
  });

  it('never exceeds 32,000 characters, whatever a caller asks for', () => {
    const items = Array.from({ length: 900 }, (_, index) =>
      item({ vuln_id: `CVE-2026-${10_000 + index}` })
    );
    expect(plainTextLength(describeItems(items, 90_000))).toBeLessThanOrEqual(32_000);
    expect(plainTextLength(renderAddedComment(items))).toBeLessThanOrEqual(8_000);
  });

  it('keeps a line break or a direction mark in a name out of the ticket', () => {
    const text = plainText(describeItems([item({ resource_name: 'app\n- forged\u202e line' })]));
    expect(text.split('\n')).toHaveLength(4);
    expect(text).toContain('on app - forged  line at');
  });

  it('renders the same findings the same way in any order', () => {
    const items = [item(), item({ vuln_id: 'CVE-2026-90002' }), item({ resource_uid: 'b' })];
    expect(describeItems([...items].reverse())).toEqual(describeItems(items));
    expect(renderCsv([...items].reverse())).toBe(renderCsv(items));
    expect(canonicalHash({ a: 1, b: [{ c: 2, d: 3 }] })).toBe(
      canonicalHash({ b: [{ d: 3, c: 2 }], a: 1 })
    );
  });

  it('numbers later parts in the summary', () => {
    expect([ticketSummary('Northwind Ledger', 1), ticketSummary('Northwind Ledger', 2)]).toEqual([
      'Northwind Ledger',
      'Northwind Ledger (part 2)',
    ]);
  });
});

describe('the CSV', () => {
  it('has one row per finding with the version to install', () => {
    const [head, row] = renderCsv([item({ fixed_os_builds: ['125.1.2.3'] })]).split('\r\n');
    expect(head).toBe(
      'vulnerability,reported_as,severity,severity_here,known_exploited,resource,resource_id,owner,' +
        'package,installed_version,fixed_version,fixed_os_build,layer,path,first_detected'
    );
    expect(row).toBe(
      'CVE-2026-90001,CVE-2026-90001,high,high,not_listed,app-01,' +
        '//compute.example.com/instances/app-01,platform,openssl,3.0.1,3.0.9,125.1.2.3,os_package,' +
        '/usr/lib/ssl,2026-12-01'
    );
  });

  it('keeps outside text from running as a formula or adding a cell', () => {
    expect(csvCell('=1+1')).toBe("'=1+1");
    expect(csvCell('  @SUM(A1)')).toBe("'  @SUM(A1)");
    expect(csvCell('\tx')).toBe("'\tx");
    expect(csvCell('\r=1')).toBe('"\'\r=1"');
    expect(csvCell('a,"b"\nc')).toBe('"a,""b""\nc"');
    expect(csvCell('1.2.3')).toBe('1.2.3');
  });
});

describe('text from outside', () => {
  it('loses every character that breaks a line, hides text or turns it around', () => {
    for (const hidden of [
      '\n',
      '\u2028',
      '\u2029',
      '\u034f',
      '\u3164',
      '\u2800',
      '\u202e',
      '\u200b',
      '\ufe0f',
      '\u{e0100}',
    ]) {
      expect(plainLine(`a${hidden}b`), hidden.codePointAt(0)!.toString(16)).toBe('a b');
    }
    expect(plainLine(' caf\u00e9 \u65e5\u672c ')).toBe('caf\u00e9 \u65e5\u672c');
  });

  it('finds a finding in the lines of a description, whatever changed about it since', () => {
    const lines = plainText(describeItems([item({ package_name: 'OpenSSL' })])).split('\n');
    expect(isCutShort(lines)).toBe(false);
    expect(describesFinding(lines, item())).toBe(true);
    expect(
      describesFinding(lines, item({ installed_versions: ['3.0.2'], state: 'resolved' }))
    ).toBe(true);
    for (const other of [
      { vuln_id: 'CVE-2026-90002' },
      { package_name: 'openssl-libs' },
      { package_name: 'ssl' },
      { resource_name: 'app-0' },
      { resource_name: 'app-010' },
      { location_path: '' },
    ]) {
      expect(describesFinding(lines, item(other)), JSON.stringify(other)).toBe(false);
    }
  });

  it('says that a severity went up without calling it a rating', () => {
    const text = plainText(describeItems([item({ effective_severity: 'critical' })]));
    expect(text).toContain('CVE-2026-90001 (High, now Critical)');
  });
});

describe('the planned writes', () => {
  const HASH = 'a'.repeat(64);
  const link = (over: Partial<TrackedLink> = {}): TrackedLink => ({
    id: 'link-1',
    group_key: HASH,
    group_label: 'High vulnerabilities on acme-prod / edge',
    part_index: 1,
    marker: `panoptes-${'a'.repeat(24)}`,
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
  const before = {
    ...item(),
    id: 'item-1',
    link_id: 'link-1',
    state_changed_at: new Date(0),
    listed: true,
  };
  const work = (over: Partial<TicketingPlan['tickets'][number]>, linkOver = {}): TicketingPlan => ({
    finding_count: 1,
    tracked_count: 1,
    skipped: {},
    creates: [],
    superseded: [],
    tickets: [
      {
        link: link(linkOver),
        tracked: [{ before, after: item(), finding: null }],
        added: [],
        action: 'none',
        severity: null,
        raised: null,
        raise_kev: false,
        ...over,
      },
    ],
  });
  const target = {
    policy_id: 'policy-1',
    labels: ['panoptes', 'fleet'],
    field_mapping: jiraFieldMappingSchema.parse({}),
    max_description_chars: 32_000,
    max_creates_per_run: 1,
    desk_url: null,
  };
  const names = (plan: TicketingPlan) =>
    planTicketingWork(plan, target).updates[0]!.actions.map(({ action }) => action);

  it('has nothing to do once the ticket shows what is stored', () => {
    const [first] = planTicketingWork(work({}), target).updates;
    expect(first!.actions.map(({ action }) => action)).toEqual(['update_description', 'attach']);
    const same = {
      content_hash: first!.text!.content_hash,
      attachment_hash: first!.text!.attachment_hash,
    };
    expect(names(work({}, same))).toEqual([]);
    expect(names(work({ severity: 'medium', raise_kev: true }, same))).toEqual([
      'set_severity',
      'set_kev',
    ]);
    expect(names(work({ action: 'close' }, same))).toEqual(['close']);
  });

  it('writes nothing to a ticket a person closed, and asks for help with one it lost track of', () => {
    expect(names(work({}, { state: 'closed_manual', closed_at: new Date(0) }))).toEqual([]);
    for (const state of ['creating', 'create_unknown', 'missing']) {
      expect(names(work({}, { state }))).toEqual(['attention']);
    }
    expect(names(work({}, { elsewhere: true }))).toEqual(['attention']);
    expect(names(work({ action: 'reopen' }, { state: 'closed_by_automation' }))).toEqual([
      'reopen',
      'update_description',
      'attach',
    ]);
  });

  it('labels each create with its own marker and holds back what is past the cap', () => {
    const create = (part_index: number) => ({
      link: null,
      group_key: HASH,
      label: 'High vulnerabilities on acme-prod / edge',
      part_index,
      original_severity: 'high' as const,
      severity: 'high' as const,
      facts: {
        severity: 'high' as const,
        owner_teams: ['platform'],
        risk_score: 3,
        kev: 'no' as const,
        public_facing: 'no' as const,
        urgent_sla: 'no' as const,
        trust_level: null,
      },
      tracked: [],
      added: [{ finding: null as never, item: item(), replaces: null }],
    });
    const plan = { ...work({}), tickets: [], creates: [create(1), create(2)] };
    const planned = planTicketingWork(plan, target);
    const { creates, later, plan_hash: hash } = planned;
    expect(
      [creates, later].map((list) => list.map(({ work: { part_index: part } }) => part))
    ).toEqual([[1], [2]]);
    expect(plannedRunActions(planned).map(({ outcome }) => outcome)).toEqual([
      'planned',
      'deferred',
    ]);
    const both = planTicketingWork(plan, { ...target, max_creates_per_run: 2 });
    expect(new Set(both.creates.map((entry) => entry.marker)).size).toBe(2);
    expect(creates[0]!.labels).toEqual(['panoptes', 'fleet', creates[0]!.marker]);
    expect(creates[0]!.action.detail).toMatchObject({ severity: 'high', findings: 1 });
    expect(planTicketingWork(plan, target).plan_hash).toBe(hash);
    expect(both.plan_hash).not.toBe(hash);
  });
});

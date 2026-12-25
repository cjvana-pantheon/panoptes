import { describe, expect, it } from 'vitest';
import {
  type Policy,
  type PolicyDraft,
  type Run,
  actionDetail,
  approvalBlock,
  exceptionProblem,
  issueKey,
  issueUrl,
  linkSchema,
  mappingProblems,
  markerUrl,
  needsAnswer,
  planNote,
  policyDraft,
  policyInput,
  policyProblems,
  policySchema,
  reasonText,
  runCounts,
  skippedLines,
  stateOf,
  underException,
} from './ticketing-model.js';

const SINK = {
  id: '00000000-0000-4000-8000-000000000001',
  name: { untrusted: true, text: 'Jira' },
} as const;
const NOW = new Date(2026, 11, 24, 12);
const draftOf = (change: Partial<PolicyDraft> = {}): PolicyDraft => ({
  ...policyDraft(null, [SINK]),
  name: 'Fleet',
  project_key: 'sec',
  ...change,
});
const stored = (change: Partial<Policy> = {}): Policy =>
  policySchema.parse({
    ...policyInput(draftOf(), null),
    id: '00000000-0000-4000-8000-000000000002',
    name: { untrusted: true, text: 'Fleet' },
    mode: 'preview',
    approved_at: null,
    next_run_at: null,
    last_run_at: null,
    last_run_status: null,
    ...change,
  });
const withFields = (draft: PolicyDraft, field: Partial<PolicyDraft['mapping']['field']>) => ({
  ...draft,
  mapping: { ...draft.mapping, field: { ...draft.mapping.field, ...field } },
});

describe('policy form', () => {
  it('starts a new policy off, on the only connection, and sends every setting', () => {
    const input = policyInput(draftOf(), null);
    expect(input).toMatchObject({
      name: 'Fleet',
      alert_sink_id: SINK.id,
      project_key: 'SEC',
      enabled: false,
      max_creates_per_run: 25,
      close_transitions: ['Done', 'Closed', 'Resolved'],
      field_mapping: {},
    });
    expect(policyDraft(null, [SINK, { ...SINK, id: SINK.id.replace(/1$/, '3') }])).toMatchObject({
      alert_sink_id: '',
    });
  });
  it('sends only what changed for a stored policy', () => {
    const policy = stored();
    const draft = policyDraft(policy);
    expect(policyInput(draft, policy)).toEqual({ name: 'Fleet' });
    expect(
      policyInput({ ...draft, min_severity: 'high', labels: 'panoptes\nfleet' }, policy)
    ).toEqual({ name: 'Fleet', min_severity: 'high', labels: ['panoptes', 'fleet'] });
    expect(policyInput({ ...draft, alert_sink_id: '' }, policy)).toEqual({
      name: 'Fleet',
      alert_sink_id: null,
    });
  });
  it('says what is wrong with each field', () => {
    const problems = policyProblems(
      draftOf({
        name: ' ',
        project_key: '1',
        issue_type: ' ',
        reopen_window_days: '-1',
        max_creates_per_run: '201',
        sync_interval_minutes: '1e2',
        max_description_chars: '',
        close_transitions: '\n',
        labels: 'two words',
      }),
      [],
      [SINK]
    );
    expect(Object.keys(problems).sort()).toEqual([
      'close_transitions',
      'issue_type',
      'labels',
      'max_creates_per_run',
      'max_description_chars',
      'name',
      'project_key',
      'reopen_window_days',
      'sync_interval_minutes',
    ]);
    expect(policyProblems(draftOf(), [' Fleet '], [SINK]).name).toContain('Another policy');
    expect(
      policyProblems(draftOf({ labels: `panoptes-${'0'.repeat(24)}` }), [], [SINK])
    ).toHaveProperty('labels');
    expect(policyProblems(draftOf(), [], [SINK])).toEqual({});
  });
  it('needs a connection that still exists only when the policy runs', () => {
    expect(policyProblems(draftOf({ alert_sink_id: '' }), [], [SINK])).toEqual({});
    expect(
      policyProblems(draftOf({ alert_sink_id: '', enabled: true }), [], [SINK])
    ).toHaveProperty('alert_sink_id');
    expect(policyProblems(draftOf(), [], []).alert_sink_id).toContain('was removed');
  });
});

describe('field mapping', () => {
  const severity = {
    critical: 'P0',
    high: 'id:10042',
    medium: 'P2',
    low: 'P3',
    info: 'label:id:5',
  };
  const mapped = withFields(
    draftOf({
      mapping: { ...draftOf().mapping, squads: 'payments = Payments = Core\nedge = id:7' },
    }),
    { severity: 'customfield_10050', squad: '10051', criticality: ' 10052 ' }
  );
  const draft: PolicyDraft = {
    ...mapped,
    mapping: { ...mapped.mapping, options: { ...mapped.mapping.options, severity } },
  };
  it('reads options by label and by ID, and gives the same text back', () => {
    expect(mappingProblems(draft.mapping)).toEqual({});
    const { field_mapping: mapping } = policyInput(draft, null);
    expect(mapping).toEqual({
      severity_field_id: 'customfield_10050',
      severity_options: {
        critical: { value: 'P0' },
        high: { id: '10042' },
        medium: { value: 'P2' },
        low: { value: 'P3' },
        info: { value: 'id:5' },
      },
      squad_field_id: 'customfield_10051',
      squad_options: { payments: { value: 'Payments = Core' }, edge: { id: '7' } },
      criticality_field_id: 'customfield_10052',
    });
    const policy = stored({ field_mapping: mapping! });
    expect(policyDraft(policy).mapping.options.severity).toEqual(severity);
    expect(policyInput(policyDraft(policy), policy)).toEqual({ name: 'Fleet' });
  });
  it('keeps an owner whose name is a property of every object', () => {
    const odd = withFields(
      { ...draft, mapping: { ...draft.mapping, squads: '__proto__ = A' } },
      {}
    );
    expect(mappingProblems(odd.mapping)).toEqual({});
    expect(mappingProblems({ ...draft.mapping, squads: 'constructor = A' })).toEqual({});
  });
  it('names the options and fields that are missing', () => {
    const lacking = {
      ...draft.mapping,
      options: { ...draft.mapping.options, severity: { ...severity, low: ' ', info: 'id:' } },
      field: { ...draft.mapping.field, kev: 'priority', trust_level: '10051' },
      squads: 'payments',
    };
    const options = ['severity.low', 'severity.info', 'kev.yes', 'kev.no'];
    const levels = ['tl1', 'tl2', 'tl3', 'tl4', 'tl5'].map((level) => `trust_level.${level}`);
    expect(mappingProblems(lacking)).toEqual({
      ...Object.fromEntries([...options, ...levels].map((key) => [key, 'Give the Jira option.'])),
      squads: '"payments": write the owner, = and the Jira option.',
      kev: 'Use a field ID such as customfield_10050.',
      trust_level: 'Squad already uses this field.',
    });
    expect(
      mappingProblems({ ...draft.mapping, field: { ...draft.mapping.field, severity: '' } })
    ).toEqual({ severity: 'Give the field ID too, or clear the options.' });
    expect(mappingProblems({ ...draft.mapping, squads: 'a = B\na = C' })).toEqual({
      squads: '"a" is listed twice.',
    });
  });
});

const run: Run = {
  id: SINK.id,
  policy_id: SINK.id,
  mode: 'preview',
  status: 'ok',
  finding_count: 4,
  tracked_count: 1,
  created_count: 2,
  updated_count: 0,
  closed_count: 1,
  reopened_count: 0,
  deferred_count: 0,
  error_count: 0,
  unresolved_create_count: 0,
  skipped_counts: {},
  field_check: 'ok',
  field_problems: [],
  coverage_status: 'complete',
  summary: { untrusted: true, text: 'Planned.' },
  started_at: '2026-12-24T12:00:00.000Z',
  finished_at: '2026-12-24T12:00:01.000Z',
};

describe('runs', () => {
  it('describes a preview as a plan and a live run as done', () => {
    expect(runCounts(run)).toBe('2 to create, 1 to close');
    expect(runCounts({ ...run, mode: 'live' })).toBe('2 created, 1 closed');
    expect(runCounts({ ...run, created_count: 0, closed_count: 0 })).toBe('No changes');
  });
  it('says when a plan would be carried out', () => {
    expect(planNote({ enabled: true, mode: 'live' })).toContain('next run makes');
    expect(planNote({ enabled: false, mode: 'live' })).toContain('no run makes');
    expect(planNote({ enabled: true, mode: 'preview' })).toContain('Nothing is written');
  });
  it('approves only a preview that checked every field', () => {
    const policy = { enabled: true, alert_sink_id: SINK.id };
    expect(approvalBlock(policy, run)).toBeNull();
    expect(approvalBlock(policy, { ...run, field_check: 'not_checked' })).toContain('not be asked');
    expect(approvalBlock(policy, { ...run, field_check: 'failed' })).toContain('every mapped');
    expect(approvalBlock(policy, { ...run, status: 'error' })).toContain('failed');
    expect(approvalBlock({ ...policy, enabled: false }, run)).toContain('Turn the policy on');
    expect(approvalBlock({ ...policy, alert_sink_id: null }, run)).toContain('connection');
  });
  it('explains skipped findings, and a reason it does not know', () => {
    expect(skippedLines({ sandbox: 0, no_fix_available: 1, below_min_severity: 1200 })).toEqual([
      '1,200: below the lowest severity',
      '1: no fix is known',
    ]);
    expect(reasonText('NEW_REASON')).toBe('new reason');
    expect(reasonText('constructor')).toBe('constructor');
  });
  it('lists what a write holds, and survives a detail it cannot read', () => {
    const detail = (value: unknown) => ({
      detail: { untrusted: true, text: JSON.stringify(value) } as const,
    });
    expect(
      actionDetail(
        detail({
          severity: 'high',
          findings: 2,
          labels: ['panoptes'],
          fields: { customfield_1: { value: 'P1' }, customfield_2: { id: '9' }, customfield_3: 4 },
          left_empty: ['squad: no owner is recorded'],
          description: 'Two findings.',
        })
      )
    ).toEqual({
      lines: [
        'Severity: high',
        'Findings: 2',
        'Labels: panoptes',
        'customfield_1: P1',
        'customfield_2: option 9',
        'customfield_3: 4',
        'Left empty, squad: no owner is recorded',
      ],
      description: 'Two findings.',
    });
    expect(actionDetail(detail({ from: 'high', to: 'low' })).lines).toEqual([
      'Severity: high to low',
    ]);
    expect(actionDetail({ detail: { untrusted: true, text: '{' } })).toEqual({
      lines: [],
      description: null,
    });
  });
});

describe('tickets', () => {
  const link = {
    id: SINK.id,
    policy_id: SINK.id,
    group_label: { untrusted: true, text: 'High on edge' },
    part_index: 1,
    marker: `panoptes-${'a'.repeat(24)}`,
    site_url: 'https://acme.example.com',
    external_issue_key: 'SEC-100',
    state: 'open',
    original_severity: 'high',
    synced_severity: null,
    kev_flagged: false,
    manual_override_fields: [],
    excepted_at: null,
    exception_until: null,
    exception_note: null,
    last_error: null,
    closed_at: null,
    last_synced_at: null,
    created_at: '2026-12-24T12:00:00.000Z',
  };
  it('links to the ticket and to the search for its label', () => {
    const parsed = linkSchema.parse(link);
    expect(issueUrl(parsed)).toBe('https://acme.example.com/browse/SEC-100');
    expect(issueUrl({ ...parsed, external_issue_key: null })).toBeNull();
    expect(new URL(markerUrl(parsed)).searchParams.get('jql')).toBe(
      `labels = "panoptes-${'a'.repeat(24)}"`
    );
  });
  it('refuses an address that is not a plain https origin', () => {
    for (const site_url of [
      'javascript:alert(1)',
      'http://acme.example.com',
      'https://a@b.example.com',
    ])
      expect(linkSchema.safeParse({ ...link, site_url }).success).toBe(false);
  });
  it('asks for an answer only where the server takes one', () => {
    const here = { site_url: 'https://acme.atlassian.net', sink_site_url: null };
    expect(needsAnswer({ ...here, state: 'create_unknown' })).toBe(true);
    expect(needsAnswer({ ...here, state: 'missing' })).toBe(true);
    expect(needsAnswer({ ...here, state: 'create_failed' })).toBe(false);
    expect(needsAnswer({ ...here, state: 'open' })).toBe(false);
    expect(needsAnswer({ ...here, state: 'open', sink_site_url: here.site_url })).toBe(false);
    expect(
      needsAnswer({ ...here, state: 'open', sink_site_url: 'https://northwind.atlassian.net' })
    ).toBe(true);
  });
  it('reads a ticket key in any case', () => {
    expect(issueKey(' sec-100 ')).toBe('SEC-100');
    expect(issueKey('SEC100')).toBeNull();
    expect(issueKey('https://acme.example.com/browse/SEC-100')).toBeNull();
  });
  it('ends an exception by its date', () => {
    const at = NOW.toISOString();
    expect(underException({ excepted_at: null, exception_until: null }, NOW.getTime())).toBe(false);
    expect(underException({ excepted_at: at, exception_until: null }, NOW.getTime())).toBe(true);
    expect(underException({ excepted_at: at, exception_until: at }, NOW.getTime())).toBe(false);
    expect(exceptionProblem('', NOW)).toBeUndefined();
    expect(exceptionProblem('2026-12-24', NOW)).toBeUndefined();
    expect(exceptionProblem('2026-12-23', NOW)).toBeDefined();
    expect(exceptionProblem('soon', NOW)).toBeDefined();
  });
  it('shows a policy that is off as off, whatever its mode', () => {
    expect(stateOf({ enabled: false, mode: 'live' }).title).toBe('Off');
    expect(stateOf({ enabled: true, mode: 'live' }).title).toBe('Live');
    expect(stateOf({ enabled: true, mode: 'preview' }).title).toBe('Preview');
  });
});

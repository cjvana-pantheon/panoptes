import { describe, expect, it } from 'vitest';
import { TRUST_LEVELS } from './fleet-inventory.js';
import {
  type JiraFieldMetadata,
  type TicketFacts,
  checkJiraFields,
  jiraFieldMappingSchema,
  liveSeverity,
  readJiraOption,
  ticketFields,
} from './ticketing-fields.js';

const levels = {
  critical: { value: 'Highest' },
  high: { value: 'High' },
  medium: { value: 'Medium' },
  low: { value: 'Low' },
  info: { value: 'Low' },
};
const yesNo = { yes: { id: '11' }, no: { id: '12' } };
const mapping = jiraFieldMappingSchema.parse({
  severity_field_id: 'customfield_10001',
  severity_options: levels,
  squad_field_id: 'customfield_10002',
  squad_options: { platform: { id: '21' } },
  criticality_field_id: 'customfield_10003',
  kev_field_id: 'customfield_10004',
  kev_options: yesNo,
  trust_level_field_id: 'customfield_10005',
  trust_level_options: Object.fromEntries(
    TRUST_LEVELS.map((level) => [level, { value: level.toUpperCase() }])
  ),
});
const facts = (over: Partial<TicketFacts> = {}): TicketFacts => ({
  severity: 'critical',
  owner_teams: ['platform'],
  risk_score: 4.25,
  kev: 'yes',
  public_facing: 'no',
  urgent_sla: 'no',
  trust_level: 'tl1',
  ...over,
});

describe('the field mapping', () => {
  it('refuses a partly mapped level, a field without options and one field used twice', () => {
    const bad = [
      { severity_field_id: 'customfield_10001', severity_options: { high: { id: '2' } } },
      { severity_field_id: 'customfield_10001' },
      { severity_options: levels },
      { kev_field_id: 'customfield_10004', kev_options: { yes: { id: '11' } } },
      { criticality_field_id: 'customfield_1', kev_field_id: 'customfield_1', kev_options: yesNo },
      { severity_field_id: 'assignee', severity_options: levels },
      { criticality_field_id: 'priority' },
      {
        kev_field_id: 'customfield_10004',
        kev_options: { yes: { value: ' Yes' }, no: { id: '1' } },
      },
    ];
    for (const input of bad) {
      expect(jiraFieldMappingSchema.safeParse(input).success, JSON.stringify(input)).toBe(false);
    }
    expect(jiraFieldMappingSchema.safeParse({}).success).toBe(true);
  });

  it('sends the mapped option and leaves unknown facts out, with the reason', () => {
    expect(ticketFields(mapping, facts())).toEqual({
      fields: {
        customfield_10001: { value: 'Highest' },
        customfield_10002: { id: '21' },
        customfield_10003: 4.25,
        customfield_10004: { id: '11' },
        customfield_10005: { value: 'TL1' },
      },
      omitted: [],
    });
    const unknown = ticketFields(
      mapping,
      facts({ kev: 'unknown', trust_level: null, owner_teams: ['toString'] })
    );
    expect(Object.keys(unknown.fields)).toEqual(['customfield_10001', 'customfield_10003']);
    expect(unknown.omitted).toEqual([
      'squad: no Jira option is mapped for toString',
      'KEV: not known',
      'trust level: a resource is not classified',
    ]);
    expect(ticketFields(mapping, facts({ owner_teams: ['platform', null] })).omitted).toEqual([
      'squad: the findings have more than one owner',
    ]);
  });
});

describe('reading a live value', () => {
  it('knows only the exact options that are mapped', () => {
    expect(liveSeverity(mapping, { id: '5', value: 'Highest' })).toBe('critical');
    // Two levels share this option. The higher one is safer to lower from.
    expect(liveSeverity(mapping, { value: 'Low' })).toBe('low');
    expect(liveSeverity(mapping, null)).toBe('empty');
    expect(liveSeverity(mapping, undefined)).toBe('empty');
    for (const [raw, unmapped] of [
      [{ value: 'high' }, 'high'],
      [{ value: 'Sev 4 - Low' }, 'Sev 4 - Low'],
      [{ value: 'Accepted risk' }, 'Accepted risk'],
      [{ id: '99' }, '99'],
      [{}, 'an unnamed option'],
      [[{ value: 'Low' }], 'a value that is not a single option'],
      ['High', 'a value that is not a single option'],
    ] as const) {
      expect(liveSeverity(mapping, raw), JSON.stringify(raw)).toEqual({ unmapped });
    }
    expect(readJiraOption({ yes: { id: '11' } }, { id: '11', value: 'Ja' })).toEqual({
      kind: 'mapped',
      names: ['yes'],
    });
  });
});

describe('checking the mapping against Jira', () => {
  const field = (fieldId: string, over: Partial<JiraFieldMetadata> = {}): JiraFieldMetadata => ({
    fieldId,
    name: fieldId,
    required: false,
    hasDefaultValue: false,
    schema: { type: 'option' },
    ...over,
  });
  const text = { schema: { type: 'string' } };
  const complete = [
    field('summary', { ...text, required: true }),
    field('description', text),
    field('labels', { schema: { type: 'array' } }),
    field('customfield_10001', {
      required: true,
      allowedValues: ['Highest', 'High', 'Medium', 'Low'].map((value) => ({ value })),
    }),
    field('customfield_10002', { allowedValues: [{ id: '21' }] }),
    field('customfield_10003', { schema: { type: 'number' } }),
    field('customfield_10004', { allowedValues: [{ id: '11' }, { id: '12' }] }),
    field('customfield_10005', {
      allowedValues: TRUST_LEVELS.map((level) => ({ value: level.toUpperCase() })),
    }),
  ];
  const without = (id: string, ...added: JiraFieldMetadata[]) => [
    ...complete.filter((entry) => entry.fieldId !== id),
    ...added,
  ];

  it('accepts a mapping Jira knows in full', () => {
    expect(checkJiraFields(mapping, complete)).toEqual([]);
  });

  it('names every option, field and required field that would stop a ticket', () => {
    expect(
      checkJiraFields(
        mapping,
        without(
          'customfield_10001',
          field('customfield_10001', { allowedValues: [{ value: 'HIGHEST' }, { value: 'High' }] })
        )
      ).toSorted()
    ).toEqual([
      'customfield_10001 (severity) has no option named Highest for critical.',
      'customfield_10001 (severity) has no option named Low for info.',
      'customfield_10001 (severity) has no option named Low for low.',
      'customfield_10001 (severity) has no option named Medium for medium.',
    ]);
    expect(checkJiraFields(mapping, without('customfield_10004'))).toEqual([
      'customfield_10004 (KEV) is not on the create screen of this issue type.',
    ]);
    expect(
      checkJiraFields(mapping, without('customfield_10003', field('customfield_10003')))
    ).toEqual(['customfield_10003 (criticality) is not a number field.']);
    expect(
      checkJiraFields(mapping, without('customfield_10002', field('customfield_10002', text)))
    ).toEqual(['customfield_10002 (squad) is not a single-select field.']);
    expect(
      checkJiraFields(mapping, [
        ...without('labels'),
        field('customfield_10009', { name: 'Root cause', required: true }),
        field('customfield_10010', { required: true, hasDefaultValue: true }),
      ])
    ).toEqual([
      'The issue type has no labels field on its create screen.',
      'Jira requires Root cause (customfield_10009), which this policy does not always fill.',
    ]);
    // A required squad field is not always filled: a ticket can have two owners.
    expect(
      checkJiraFields(
        mapping,
        without(
          'customfield_10002',
          field('customfield_10002', { required: true, allowedValues: [{ id: '21' }] })
        )
      )
    ).toHaveLength(1);
  });
});

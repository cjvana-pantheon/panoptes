import { expect, it } from 'vitest';
import { jiraFieldMappingSchema } from './ticketing-fields.js';
import {
  ticketingConfigHash,
  ticketingSyncItemFromRow,
  ticketingSyncRecords,
} from './ticketing-records.js';

const HASH = 'a'.repeat(64);
const settings = {
  alert_sink_id: '00000000-0000-4000-8000-000000000001',
  project_key: 'SEC',
  issue_type: 'Task',
  grouping_mode: 'per_resource_severity_date' as const,
  min_severity: 'medium' as const,
  kev_bypasses_min_severity: true,
  require_fix_available: true,
  bypass_fix_gate_for_kev: true,
  exclude_sandbox: true,
  skip_p2_not_exploitable: true,
  honor_vex_not_affected: false,
  allow_lower_only_writeback: false,
  auto_close_resolved: true,
  reopen_window_days: 7,
  close_transitions: ['Done'],
  reopen_transitions: ['Reopen'],
  max_description_chars: 32_000,
  exclude_path_globs: [],
  field_mapping: jiraFieldMappingSchema.parse({
    kev_field_id: 'customfield_1',
    kev_options: { yes: { id: '1' }, no: { id: '2' } },
  }),
  labels: ['panoptes'],
};
const SINK = {
  site_url: 'https://acme.atlassian.net',
  email: 'sync@example.com',
  secret_fingerprint: HASH,
};

it('approves exactly the settings that decide what is written, on one site', () => {
  const approved = ticketingConfigHash(settings, SINK);
  expect(approved).toMatch(/^[0-9a-f]{64}$/);
  const reordered = {
    ...settings,
    field_mapping: jiraFieldMappingSchema.parse({
      kev_options: { no: { id: '2' }, yes: { id: '1' } },
      kev_field_id: 'customfield_1',
    }),
  };
  expect(ticketingConfigHash(reordered, SINK)).toBe(approved);
  // How often it runs and how much it creates at once don't change what a ticket says.
  const pace = { ...settings, max_creates_per_run: 3, sync_interval_minutes: 15, enabled: true };
  expect(ticketingConfigHash(pace, SINK)).toBe(approved);
  for (const sink of [
    { ...SINK, site_url: 'https://other.atlassian.net' },
    { ...SINK, email: 'other@example.com' },
    { ...SINK, email: undefined },
    null,
  ]) {
    expect(ticketingConfigHash(settings, sink)).not.toBe(approved);
  }
  // A new token is the same login only when the sink names its email.
  const rotated = { secret_fingerprint: 'b'.repeat(64) };
  expect(ticketingConfigHash(settings, { ...SINK, ...rotated })).toBe(approved);
  const unnamed = { ...SINK, email: undefined };
  expect(ticketingConfigHash(settings, { ...unnamed, ...rotated })).not.toBe(
    ticketingConfigHash(settings, unnamed)
  );
  expect(ticketingConfigHash(settings, { ...SINK, email: 'Sync@Example.com' })).toBe(approved);
  for (const change of [
    { project_key: 'OPS' },
    { min_severity: 'low' as const },
    { auto_close_resolved: false },
    { close_transitions: ['Closed'] },
    { labels: [] },
  ]) {
    expect(ticketingConfigHash({ ...settings, ...change }, SINK)).not.toBe(approved);
  }
});

it('hands outside text to a reader marked, and the first day as a plain date', () => {
  const id = '00000000-0000-4000-8000-000000000001';
  const at = new Date('2026-12-05T12:00:00Z');
  const row = ticketingSyncItemFromRow({
    id,
    policy_id: id,
    link_id: id,
    vuln_id: 'CVE-2026-90001',
    claimed_as: ['CVE-2026-90001'],
    cloud_resource_id: null,
    resource_uid: 'uid',
    resource_name: 'app-01',
    owner_team: null,
    software_ids: [],
    package_name: 'openssl',
    installed_versions: ['1'],
    fixed_versions: [],
    fixed_os_builds: [],
    source_layer: 'library',
    location_path: '',
    original_severity: 'high',
    effective_severity: null,
    kev_state: 'unknown',
    first_detected: new Date('2026-12-01T00:00:00Z'),
    affected_at: at,
    state: 'open',
    state_reason: 'affected',
    state_changed_at: at,
    listed_at: null,
    superseded_at: null,
    created_at: at,
    updated_at: at,
  });
  expect(row.first_detected).toBe('2026-12-01');
  expect(row.resource_name).toEqual({ untrusted: true, text: 'app-01' });
  for (const [name, table] of Object.entries(ticketingSyncRecords)) {
    expect(Object.keys(table.schema.shape), name).toEqual(Object.keys(table.row.shape));
  }
});

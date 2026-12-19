// The stand-in for the monitored security_monitor views: its column lists come from the
// synthetic generic reference migration, and a contract that differs from that file fails loudly.

import { MONITOR_VIEWS, MONITOR_VIEW_SPECS } from '@panoptes/core';
import { describe, expect, it } from 'vitest';
import {
  contractDrift,
  readMonitorMigrations,
  readViewColumns,
  sqlLiteral,
  standInSchemaSql,
} from './stand-in.js';

const migration = readMonitorMigrations();

describe('readViewColumns', () => {
  it('finds the 25 core views of the reference migration with their columns in order', () => {
    const views = readViewColumns(migration);
    expect([...views.keys()].sort()).toEqual([...MONITOR_VIEWS].sort());
    // A CASE, a substring() with commas in it and a cast, all inside one select list.
    expect(views.get('rate_limit_attempts')).toEqual([
      'id',
      'address',
      'subject_kind',
      'user_id',
      'endpoint_name',
      'attempt_count',
      'window_start',
      'created_at',
    ]);
    // A subquery holding its own FROM, ORDER BY and LIMIT.
    expect(views.get('organizations')).toEqual(['id', 'created_at', 'owner_user_id']);
    // JSON reads and renames.
    expect(views.get('auth_audit_entries')).toEqual([
      'id',
      'created_at',
      'ip_address',
      'action',
      'actor_id',
      'log_type',
    ]);
  });

  it('agrees with the collector contract for every view', () => {
    expect(contractDrift(readViewColumns(migration))).toEqual([]);
    for (const view of MONITOR_VIEWS) {
      expect(MONITOR_VIEW_SPECS[view].columns.length).toBeGreaterThan(0);
    }
  });
});

describe('standInSchemaSql', () => {
  it('refuses a migration whose views differ from the contract, naming the view', () => {
    const renamed = migration.replace('setting_name,', 'setting_key,');
    expect(renamed).not.toBe(migration);
    expect(() => standInSchemaSql({ migration: renamed, role: 'r', password: 'p' })).toThrow(
      /app_config_changes/
    );
    const dropped = migration.replace('CREATE OR REPLACE VIEW security_monitor.organizations', '-');
    expect(() => standInSchemaSql({ migration: dropped, role: 'r', password: 'p' })).toThrow(
      /organizations/
    );
  });

  it('makes a table per view and a login that may read only that schema', () => {
    const sql = standInSchemaSql({
      migration,
      role: 'monitor_x',
      password: 'pw',
      omit: ['subscriptions'],
    });
    expect(sql).toContain('create table security_monitor.rate_limit_attempts (');
    expect(sql).toContain('scopes text[]');
    expect(sql).not.toContain('security_monitor.subscriptions (');
    expect(sql).toContain('grant usage on schema security_monitor to monitor_x');
    expect(sql).toContain('grant select on all tables in schema security_monitor to monitor_x');
  });
});

describe('sqlLiteral', () => {
  it('quotes text, dates, arrays and null', () => {
    expect(sqlLiteral("it's")).toBe("'it''s'");
    expect(sqlLiteral(null)).toBe('null');
    expect(sqlLiteral(5)).toBe('5');
    expect(sqlLiteral(new Date('2026-12-10T00:00:00.000Z'))).toBe("'2026-12-10T00:00:00.000Z'");
    expect(sqlLiteral(['a', "b'"])).toBe("array['a', 'b''']::text[]");
  });
});

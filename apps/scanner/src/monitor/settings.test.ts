// The collector's one connection setting: unset means no source, a host other than this machine
// must use TLS, and a setting that cannot be used is refused with a class, never with its text.

import { describe, expect, it } from 'vitest';
import {
  DEFAULT_CA_FILE,
  catalogTiesForSources,
  readMonitorConfig,
  readMonitorSettings,
  readMonitorSources,
} from './settings.js';

const SECRET = 'not-a-real-password-7f3a';

/** A stand-in for the authority file the image ships. */
const CA = '-----BEGIN CERTIFICATE-----\nstand-in\n-----END CERTIFICATE-----\n';

function read(env: Record<string, string>) {
  return readMonitorSettings(env, (file) => (file === DEFAULT_CA_FILE ? CA : undefined));
}

describe('readMonitorSettings', () => {
  it('says no source when the setting is unset or empty', () => {
    expect(read({})).toEqual({ configured: false, label: null, source: 'monitor' });
    expect(
      read({ PANOPTES_MONITOR_DATABASE_URL: '', PANOPTES_MONITOR_SOURCE_NAME: 'staging' })
    ).toEqual({ configured: false, label: 'staging', source: 'monitor-staging' });
    // What compose passes the default scanner: both settings present and empty.
    expect(read({ PANOPTES_MONITOR_DATABASE_URL: '', PANOPTES_MONITOR_SOURCE_NAME: '' })).toEqual({
      configured: false,
      label: null,
      source: 'monitor',
    });
  });

  it('requires TLS for a host other than this machine, and verifies it unless told not to', () => {
    const remote = read({
      PANOPTES_MONITOR_DATABASE_URL: `postgresql://monitor:${SECRET}@db.abcdefghijklmnop.supabase.co:5432/postgres`,
      PANOPTES_MONITOR_SOURCE_NAME: 'production',
    });
    expect(remote).toMatchObject({
      configured: true,
      label: 'production',
      source: 'monitor-production',
      connection: {
        host: 'db.abcdefghijklmnop.supabase.co',
        port: 5432,
        database: 'postgres',
        username: 'monitor',
        ssl: 'verify-full',
        ca: CA,
      },
    });
    const verified = read({
      PANOPTES_MONITOR_DATABASE_URL: `postgres://monitor:${SECRET}@[2001:db8::5]:5432/postgres?sslmode=verify-full`,
    });
    expect(verified).toMatchObject({ connection: { host: '2001:db8::5', ssl: 'verify-full' } });
    const fallback = read({
      PANOPTES_MONITOR_DATABASE_URL: `postgres://monitor:${SECRET}@db.example.org/postgres?sslmode=require`,
    });
    expect(fallback).toMatchObject({ connection: { ssl: 'require', ca: null } });
    for (const mode of ['disable', 'allow', 'prefer']) {
      expect(
        read({
          PANOPTES_MONITOR_DATABASE_URL: `postgres://monitor:${SECRET}@db.example.org/postgres?sslmode=${mode}`,
        })
      ).toEqual({ configured: true, label: null, source: 'monitor', error: 'tls_required' });
    }
  });

  it('allows a plain connection to this machine only', () => {
    for (const host of ['127.0.0.1', 'localhost', '[::1]', '127.8.9.10']) {
      expect(
        read({
          PANOPTES_MONITOR_DATABASE_URL: `postgres://monitor:${SECRET}@${host}:55432/panoptes`,
        })
      ).toMatchObject({
        configured: true,
        connection: { ssl: false, port: 55432, database: 'panoptes' },
      });
    }
  });

  it('refuses a setting it cannot use, by class, never repeating the setting', () => {
    const refused = [
      'not a url',
      `mysql://monitor:${SECRET}@db.example.org/postgres`,
      `postgres://:${SECRET}@db.example.org/postgres`,
      `postgres://monitor:${SECRET}@db.example.org/postgres?options=-c%20role%3Dpostgres`,
      `postgres://monitor:${SECRET}@db.example.org:99999/postgres`,
      `postgres://monitor:${SECRET}%ZZ@127.0.0.1:5432/postgres`,
      `postgres://mon%ZZitor:${SECRET}@127.0.0.1:5432/postgres`,
      `postgres://monitor:${SECRET}@127.0.0.1:5432/post%ZZgres`,
    ];
    for (const url of refused) {
      const settings = read({ PANOPTES_MONITOR_DATABASE_URL: url });
      expect(settings).toEqual({
        configured: true,
        label: null,
        source: 'monitor',
        error: 'invalid_setting',
      });
      expect(JSON.stringify(settings)).not.toContain(SECRET);
    }
    expect(
      read({
        PANOPTES_MONITOR_DATABASE_URL: `postgres://m:${SECRET}@127.0.0.1/x`,
        PANOPTES_MONITOR_SOURCE_NAME: 'dev',
      })
    ).toEqual({ configured: true, label: null, source: 'monitor', error: 'invalid_setting' });
  });

  it('supports concurrent staging and production database URLs while remaining compatible with single-source PANOPTES_MONITOR_DATABASE_URL', () => {
    const readMulti = (env: Record<string, string>) =>
      readMonitorSources(env, (file) => (file === DEFAULT_CA_FILE ? CA : undefined));

    const both = readMulti({
      PANOPTES_MONITOR_STAGING_DATABASE_URL: `postgresql://mon:${SECRET}@db.staging.supabase.co:5432/postgres`,
      PANOPTES_MONITOR_PRODUCTION_DATABASE_URL: `postgresql://mon:${SECRET}@db.prod.supabase.co:5432/postgres`,
    });
    expect(both.map((s) => [s.source, s.label, s.configured])).toEqual([
      ['monitor-staging', 'staging', true],
      ['monitor-production', 'production', true],
    ]);
    // Without PANOPTES_MONITOR_CATALOG_REPO set, no repository tie is assumed by default.
    const untied = catalogTiesForSources({}, both);
    expect(untied.get('monitor-staging')).toBeNull();
    expect(untied.get('monitor-production')).toBeNull();

    const ties = catalogTiesForSources({ PANOPTES_MONITOR_CATALOG_REPO: 'acme/app' }, both);
    expect(ties.get('monitor-staging')).toEqual({ repo: 'acme/app', branch: 'staging' });
    expect(ties.get('monitor-production')).toEqual({ repo: 'acme/app', branch: 'main' });

    // Single-source PANOPTES_MONITOR_DATABASE_URL + PANOPTES_MONITOR_SOURCE alias still works cleanly.
    const single = readMulti({
      PANOPTES_MONITOR_DATABASE_URL: `postgresql://mon:${SECRET}@127.0.0.1:5432/postgres`,
      PANOPTES_MONITOR_SOURCE: 'staging',
    });
    expect(single).toHaveLength(1);
    expect(single[0]).toMatchObject({
      configured: true,
      label: 'staging',
      source: 'monitor-staging',
    });

    // Explicit staging URL takes precedence over single-source staging URL without duplicating source names.
    const deduped = readMulti({
      PANOPTES_MONITOR_STAGING_DATABASE_URL: `postgresql://mon:${SECRET}@127.0.0.1:5433/staging`,
      PANOPTES_MONITOR_DATABASE_URL: `postgresql://mon:${SECRET}@127.0.0.1:5432/single`,
      PANOPTES_MONITOR_SOURCE_NAME: 'staging',
    });
    expect(deduped).toHaveLength(1);
    expect(deduped[0]).toMatchObject({
      source: 'monitor-staging',
      connection: { port: 5433, database: 'staging' },
    });

    // Legacy PANOPTES_MONITOR_CATALOG_BRANCH must not leak onto explicit per-env production source.
    const multiEnv = {
      PANOPTES_MONITOR_STAGING_DATABASE_URL: `postgresql://mon:${SECRET}@127.0.0.1:5433/staging`,
      PANOPTES_MONITOR_PRODUCTION_DATABASE_URL: `postgresql://mon:${SECRET}@127.0.0.1:5434/prod`,
      PANOPTES_MONITOR_CATALOG_REPO: 'acme/app',
      PANOPTES_MONITOR_CATALOG_BRANCH: 'staging',
    };
    const multiSources = readMonitorSources(multiEnv);
    const multiTies = catalogTiesForSources(multiEnv, multiSources);
    expect(multiTies.get('monitor-staging')).toEqual({ repo: 'acme/app', branch: 'staging' });
    expect(multiTies.get('monitor-production')).toEqual({ repo: 'acme/app', branch: 'main' });
  });
});

describe('readMonitorConfig', () => {
  it('loads and merges custom views from PANOPTES_MONITOR_CONFIG_PATH and PANOPTES_MONITOR_EXTRA_VIEWS', () => {
    const fileConfig = JSON.stringify({
      extra_base_tables: ['internal.custom_share_attempts'],
      extra_views: [
        {
          view: 'custom_share_password_attempts',
          kind: 'counter',
          columns: [
            ['share_id', 'uuid'],
            ['visitor_address', 'text'],
            ['attempt_count', 'integer'],
            ['window_start', 'timestamptz'],
            ['locked_until', 'timestamptz'],
            ['updated_at', 'timestamptz'],
          ],
          key_cols: ['share_id', 'visitor_address'],
          count_col: 'attempt_count',
          window_col: 'window_start',
          updated_col: 'updated_at',
          locked_until_col: 'locked_until',
          action: 'share_verify_failed',
          outcome: 'failure',
          per_attempt: true,
          ip_col: 'visitor_address',
          target_kind: 'share_link',
          target_col: 'share_id',
        },
      ],
    });
    const envExtra = JSON.stringify([
      {
        view: 'custom_export_events',
        kind: 'log',
        columns: [
          ['id', 'uuid'],
          ['created_at', 'timestamptz'],
          ['actor_id', 'uuid'],
          ['export_kind', 'text'],
        ],
        time_col: 'created_at',
        key_col: 'id',
        action: 'export',
        actor_col: 'actor_id',
        target_kind: 'export_job',
        target_col: 'export_kind',
      },
    ]);
    const cfg = readMonitorConfig(
      {
        PANOPTES_MONITOR_CONFIG_PATH: '/etc/panoptes/monitor.json',
        PANOPTES_MONITOR_EXTRA_VIEWS: envExtra,
      },
      (file) => {
        if (file === '/etc/panoptes/monitor.json') return fileConfig;
        throw new Error('ENOENT');
      }
    );
    expect(cfg.extra_base_tables).toEqual(['internal.custom_share_attempts']);
    expect(cfg.extra_views.map((v) => v.view)).toEqual([
      'custom_share_password_attempts',
      'custom_export_events',
    ]);
  });

  it('rejects collisions with core views, invalid identifiers, and relative config paths', () => {
    expect(() =>
      readMonitorConfig({ PANOPTES_MONITOR_CONFIG_PATH: 'relative/monitor.json' })
    ).toThrow(/PANOPTES_MONITOR_CONFIG_PATH/);
    expect(() =>
      readMonitorConfig({
        PANOPTES_MONITOR_EXTRA_VIEWS: JSON.stringify([
          {
            view: 'auth_audit_entries',
            kind: 'log',
            columns: [
              ['id', 'uuid'],
              ['created_at', 'timestamptz'],
            ],
            time_col: 'created_at',
            key_col: 'id',
          },
        ]),
      })
    ).toThrow(/PANOPTES_MONITOR_EXTRA_VIEWS/);
    expect(() =>
      readMonitorConfig({
        PANOPTES_MONITOR_EXTRA_VIEWS: JSON.stringify([
          {
            view: 'bad;drop table events',
            kind: 'log',
            columns: [
              ['id', 'uuid'],
              ['created_at', 'timestamptz'],
            ],
            time_col: 'created_at',
            key_col: 'id',
          },
        ]),
      })
    ).toThrow(/PANOPTES_MONITOR_EXTRA_VIEWS/);
  });
});

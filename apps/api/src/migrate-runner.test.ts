import type { Sql } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { applyMigrations, parseMigrateWaitSeconds } from './migrate-runner.js';

function fakeSql(closed: { count: number }): Sql {
  return {
    end: () => {
      closed.count += 1;
      return Promise.resolve();
    },
  } as unknown as Sql;
}

describe('migration runner wait and retry behavior', () => {
  it('parses and caps PANOPTES_MIGRATE_WAIT_SECONDS cleanly', () => {
    expect(parseMigrateWaitSeconds(undefined)).toBe(0);
    expect(parseMigrateWaitSeconds('')).toBe(0);
    expect(parseMigrateWaitSeconds('0')).toBe(0);
    expect(parseMigrateWaitSeconds('90')).toBe(90);
    expect(parseMigrateWaitSeconds('999')).toBe(300);
    expect(() => parseMigrateWaitSeconds('-5')).toThrow(
      'Invalid PANOPTES_MIGRATE_WAIT_SECONDS value.'
    );
    expect(() => parseMigrateWaitSeconds('abc')).toThrow(
      'Invalid PANOPTES_MIGRATE_WAIT_SECONDS value.'
    );
  });

  it('retries transient connection/startup errors until PostgreSQL accepts connections', async () => {
    let clock = 1_000;
    let attempts = 0;
    const closed = { count: 0 };
    const sleeps: number[] = [];
    const out: string[] = [];
    const errOut: string[] = [];

    const files = await applyMigrations(
      {
        DATABASE_URL: 'postgresql://postgres:owner_secret_value_123456@127.0.0.1:5432/panoptes',
        PANOPTES_APP_DB_PASSWORD: 'app_secret_value_123456',
        PANOPTES_MIGRATE_WAIT_SECONDS: '30',
      },
      {
        createDb: () => fakeSql(closed),
        prepareDatabase: () => {
          attempts += 1;
          if (attempts === 1) {
            const e = new Error('connect ECONNREFUSED') as Error & { code: string };
            e.code = 'ECONNREFUSED';
            return Promise.reject(e);
          }
          if (attempts === 2) {
            const e = new Error('the database system is starting up') as Error & { code: string };
            e.code = '57P03';
            return Promise.reject(e);
          }
          return Promise.resolve(['0001_initial.sql', '0002_next.sql']);
        },
        now: () => clock,
        sleep: (ms) => {
          sleeps.push(ms);
          clock += ms;
          return Promise.resolve();
        },
        stdout: (line) => out.push(line),
        stderr: (line) => errOut.push(line),
        retryIntervalMs: 2_000,
      }
    );

    expect(files).toEqual(['0001_initial.sql', '0002_next.sql']);
    expect(attempts).toBe(3);
    expect(closed.count).toBe(3);
    expect(sleeps).toEqual([2_000, 2_000]);
    expect(out.join('')).toContain('Database ready. Applied 2 migrations.');
    expect(errOut.join('')).toContain('ECONNREFUSED');
    expect(errOut.join('')).toContain('57P03');
    expect(errOut.join('')).not.toContain('owner_secret_value_123456');
    expect(errOut.join('')).not.toContain('app_secret_value_123456');
  });

  it('fails immediately without retrying on auth, privilege, TLS, or password errors', async () => {
    let attempts = 0;
    const closed = { count: 0 };
    const sleeps: number[] = [];

    const authErr = new Error('password authentication failed') as Error & { code: string };
    authErr.code = '28P01';

    await expect(
      applyMigrations(
        {
          DATABASE_URL: 'postgresql://postgres:owner_secret_value_123456@127.0.0.1:5432/panoptes',
          PANOPTES_APP_DB_PASSWORD: 'app_secret_value_123456',
          PANOPTES_MIGRATE_WAIT_SECONDS: '90',
        },
        {
          createDb: () => fakeSql(closed),
          prepareDatabase: () => {
            attempts += 1;
            return Promise.reject(authErr);
          },
          sleep: (ms) => {
            sleeps.push(ms);
            return Promise.resolve();
          },
          stderr: () => {},
        }
      )
    ).rejects.toThrow('password authentication failed');

    expect(attempts).toBe(1);
    expect(closed.count).toBe(1);
    expect(sleeps).toEqual([]);
  });

  it('stops retrying once the wait deadline expires', async () => {
    let clock = 0;
    let attempts = 0;
    const closed = { count: 0 };

    const connErr = new Error('connect ECONNREFUSED') as Error & { code: string };
    connErr.code = 'ECONNREFUSED';

    await expect(
      applyMigrations(
        {
          DATABASE_URL: 'postgresql://postgres:owner_secret_value_123456@127.0.0.1:5432/panoptes',
          PANOPTES_APP_DB_PASSWORD: 'app_secret_value_123456',
          PANOPTES_MIGRATE_WAIT_SECONDS: '5',
        },
        {
          createDb: () => fakeSql(closed),
          prepareDatabase: () => {
            attempts += 1;
            return Promise.reject(connErr);
          },
          now: () => clock,
          sleep: (ms) => {
            clock += ms;
            return Promise.resolve();
          },
          stderr: () => {},
          retryIntervalMs: 2_000,
        }
      )
    ).rejects.toThrow('connect ECONNREFUSED');

    // t=0 (sleep 2s) -> t=2000 (sleep 2s) -> t=4000 (sleep 1s) -> t=5000 (rethrow)
    expect(attempts).toBe(4);
    expect(closed.count).toBe(4);
  });
});

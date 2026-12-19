import type { Sql } from 'postgres';
import { expect, it, vi } from 'vitest';
import { createDb } from './client.js';
import { migrate } from './migrate.js';
import { withEmptyTestDb, withRuntimeTestDbTemplate } from './testing.js';

function present(db: Sql, names: string[]) {
  return db`select datname from pg_database where datname=any(${names}::text[])`;
}

function connections(db: Sql, name: string) {
  // PostgreSQL can still be retiring an autovacuum worker after the template
  // stops accepting connections. Keep all client and unknown backend types.
  return db`select pid=pg_backend_pid() as this_client, backend_type from pg_stat_activity
    where datname=${name} and backend_type is distinct from 'autovacuum worker'`;
}

it('rejects invalid configuration before calling a fresh or worker fixture', async () => {
  const use = vi.fn(() => Promise.resolve());
  try {
    vi.stubEnv('DATABASE_URL', 'invalid');
    await expect(withEmptyTestDb(use)).rejects.toThrow('local PostgreSQL');
    await expect(withRuntimeTestDbTemplate(use)).rejects.toThrow('local PostgreSQL');
    expect(use).not.toHaveBeenCalled();
  } finally {
    vi.unstubAllEnvs();
  }
});

it('clones a frozen migrated database with the original application privileges', () =>
  withRuntimeTestDbTemplate(async (run, template) => {
    const first = await run(async (app, owner, connection) => {
      const url = new URL(connection);
      const name = url.pathname.slice(1);
      expect(name).toMatch(/^desk_test_[0-9a-f]{32}$/);
      expect(name).not.toBe(template);
      expect(url.username).toBe('panoptes_app');
      expect(await owner`select datallowconn from pg_database where datname=${template}`).toEqual([
        { datallowconn: false },
      ]);
      expect(await connections(owner, template)).toEqual([]);
      expect(await connections(owner, name)).toContainEqual({
        this_client: true,
        backend_type: 'client backend',
      });
      expect(await owner`select current_database() as name`).toEqual([{ name }]);
      expect(await migrate(owner)).toEqual([]);
      expect(
        await app`select current_database() as name, current_user as role,
          has_database_privilege(current_database(),'CREATE') as create_db_objects,
          has_database_privilege(current_database(),'TEMP') as temporary_tables`
      ).toEqual([
        { name, role: 'panoptes_app', create_db_objects: false, temporary_tables: false },
      ]);
      await expect(app`create temporary table scratch(id int)`).rejects.toMatchObject({
        code: '42501',
      });
      await expect(app`delete from schema_migrations where false`).rejects.toMatchObject({
        code: '42501',
      });
      await app`insert into accounts(email,display_name,role) values('test@example.test','A','member')`;
      await owner`create table fixture_only(id int)`;
      return name;
    });

    await run(async (app, owner) => {
      expect(await present(owner, [first])).toEqual([]);
      expect(await app`select id from accounts`).toEqual([]);
      expect(await owner`select to_regclass('fixture_only') as relation`).toEqual([
        { relation: null },
      ]);
    });
  }));

it('isolates concurrent workers and journeys, even with identical unique keys', () =>
  withEmptyTestDb(async (observer) => {
    const names = new Set<string>();
    const clients = new Set<Sql>();
    await Promise.all(
      Array.from({ length: 2 }, () =>
        withRuntimeTestDbTemplate(async (run, template) => {
          names.add(template);
          await Promise.all(
            Array.from({ length: 2 }, () =>
              run(async (app, owner, connection) => {
                clients.add(app);
                clients.add(owner);
                names.add(new URL(connection).pathname.slice(1));
                await app`insert into accounts(email,display_name,role) values('same@example.test','A','admin')`;
                expect(await owner`select display_name from accounts`).toEqual([
                  { display_name: 'A' },
                ]);
              })
            )
          );
        })
      )
    );
    expect(names.size).toBe(6);
    expect(clients.size).toBe(8);
    expect(await present(observer, [...names])).toEqual([]);
  }));

it('removes failed journeys and their template without disturbing a sibling database', () =>
  withEmptyTestDb(async (sibling) => {
    await sibling`create table sibling_data(id int)`;
    await sibling`insert into sibling_data values (1)`;
    const workerError = new Error('Worker stopped');
    const journeyError = new Error('Journey failed');
    const owned: string[] = [];
    let extra: Sql | undefined;
    try {
      await expect(
        withRuntimeTestDbTemplate(async (run, template) => {
          owned.push(template);
          await expect(
            run(async (_app, _owner, connection) => {
              owned.push(new URL(connection).pathname.slice(1));
              extra = createDb(connection);
              await extra`select 1`;
              throw journeyError;
            })
          ).rejects.toBe(journeyError);
          expect(await present(sibling, owned)).toEqual([{ datname: template }]);
          await run(async (app) => {
            expect(await app`select id from accounts`).toEqual([]);
          });
          throw workerError;
        })
      ).rejects.toBe(workerError);
      expect(await present(sibling, owned)).toEqual([]);
      expect(await sibling`select id from sibling_data`).toEqual([{ id: 1 }]);
    } finally {
      await extra?.end({ timeout: 5 });
    }
  }));

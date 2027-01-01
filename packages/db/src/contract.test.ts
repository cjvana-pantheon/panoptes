import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DEEP_AUDIT_SKILL_COMMIT,
  DEEP_AUDIT_SKILL_VERSION,
  MODEL_HOLD_ERRORS,
  VULN_ID_PATTERN,
  accountFromRow,
  sessionFromRow,
  TABLE_RECORDS,
} from '@panoptes/core';
import { describe, expect, it, vi } from 'vitest';
import type { Sql } from 'postgres';
import { createDb } from './client.js';
import { migrate, MIGRATIONS_DIR } from './migrate.js';
import { prepareDatabase } from './runtime.js';
import {
  withEmptyTestDb,
  withRuntimeTestDb,
  withScannerTestDb,
  withTestDb,
  testDatabaseUrl,
} from './testing.js';

async function temporaryDirectory(run: (directory: string) => Promise<void>) {
  const directory = await mkdtemp(join(tmpdir(), 'desk-migrations-'));
  try {
    await run(directory);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

describe('database contract', () => {
  it('replays once across concurrent owners and matches every declared table, column and nullability', () =>
    withEmptyTestDb(async (owner, url) => {
      const other = createDb(url);
      try {
        const plans = await Promise.all([migrate(owner), migrate(other)]);
        const files = (await readdir(MIGRATIONS_DIR))
          .filter((name) => name.endsWith('.sql'))
          .sort();
        expect(plans).toContainEqual(files);
        expect(plans).toContainEqual([]);
        expect(await migrate(owner)).toEqual([]);
        const rows = await owner<{ table_name: string; column_name: string; nullable: boolean }[]>`
          select c.table_name,c.column_name,c.is_nullable='YES' as nullable
          from information_schema.columns c
          join information_schema.tables t
            using(table_catalog,table_schema,table_name)
          join pg_catalog.pg_class cls
            on cls.relname=c.table_name and cls.relnamespace='public'::regnamespace
          where table_schema='public' and t.table_type='BASE TABLE'
            and not cls.relispartition
            and c.table_name<>'schema_migrations' order by c.table_name,c.column_name`;
        expect([...new Set(rows.map((r) => r.table_name))].sort()).toEqual(
          Object.keys(TABLE_RECORDS).sort()
        );
        for (const [table, record] of Object.entries(TABLE_RECORDS)) {
          const fields = rows.filter((r) => r.table_name === table);
          expect(fields.map((r) => r.column_name).sort(), table).toEqual(
            Object.keys(record.row.shape).sort()
          );
          const shape: Record<string, { safeParse(input: unknown): { success: boolean } }> =
            record.row.shape;
          const nullable = Object.entries(shape)
            .filter(([, s]) => s.safeParse(null).success)
            .map(([name]) => name)
            .sort();
          expect(
            fields
              .filter((r) => r.nullable)
              .map((r) => r.column_name)
              .sort(),
            table
          ).toEqual(nullable);
        }
      } finally {
        await other.end({ timeout: 5 });
      }
    }));

  it('rolls back an entire broken release and rejects missing, reordered and modified history', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        await expect(migrate(owner, dir)).rejects.toThrow('No database migrations');
        const file = (s: string) => join(dir, s + '.sql');
        const initial = 'create table sample(id integer);';
        await writeFile(file('0001_sample'), initial);
        await writeFile(file('0003_data'), 'insert into no_table values(1);');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0003_data.sql');
        expect(
          await owner`select to_regclass('sample') as sample,to_regclass('schema_migrations') as ledger`
        ).toEqual([{ sample: null, ledger: null }]);
        await writeFile(file('0003_data'), 'insert into sample values(7);');
        expect(await migrate(owner, dir)).toEqual(['0001_sample.sql', '0003_data.sql']);
        await writeFile(file('0001_sample'), initial + ' ');
        await expect(migrate(owner, dir)).rejects.toThrow('installed migration changed');
        await writeFile(file('0001_sample'), initial);
        await writeFile(file('0002_late'), 'select 1;');
        await expect(migrate(owner, dir)).rejects.toThrow('migration order differs');
        await rm(file('0002_late'));
        await rm(file('0003_data'));
        await expect(migrate(owner, dir)).rejects.toThrow('migration order differs');
        expect(await owner`select id from sample`).toEqual([{ id: 7 }]);
      });
    }));

  it('upgrades only original, unambiguous false-positive decisions without reusing a later severity', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        for (const file of await readdir(MIGRATIONS_DIR)) {
          if (file.endsWith('.sql') && file < '0051_')
            await writeFile(join(dir, file), await readFile(join(MIGRATIONS_DIR, file)));
        }
        await migrate(owner, dir);
        await owner`insert into assets(kind,key,name) values ('repo','sample','Example')`;
        await owner`insert into findings(asset_id,fingerprint,source,rule_id,severity,title,status,resolved_at,suppressed_reason)
       select id, tag,'scanner','example','low','Example','false_positive',now(),'Reviewed'
        from assets cross join unnest(array['known','rebuilt','missing','ambiguous']) as input(tag)`;
        await owner`update findings set severity='critical'`;
        await owner`update report_finding_history h set reconstructed=true from findings f
       where f.id=h.finding_id and f.fingerprint='rebuilt' and h.transition='false_positive'`;
        await owner`update findings set resolved_at=resolved_at+interval '1 minute' where fingerprint='missing'`;
        await owner`insert into report_finding_history(finding_id,transition,at,source,severity,first_seen_at)
      select id,status,resolved_at,source,severity,first_seen_at from findings where fingerprint='ambiguous'`;
        const before = await owner`select * from report_finding_history order by id`;
        await migrate(owner);
        expect(await owner`select * from report_finding_history order by id`).toEqual(before);
        expect(
          await owner`select fingerprint,false_positive_severity from findings
       where severity='critical' and status='false_positive' order by fingerprint`
        ).toEqual([
          { fingerprint: 'ambiguous', false_positive_severity: null },
          { fingerprint: 'known', false_positive_severity: 'low' },
          { fingerprint: 'missing', false_positive_severity: null },
          { fingerprint: 'rebuilt', false_positive_severity: null },
        ]);
        await expect(
          owner`update findings set false_positive_severity='unknown'`
        ).rejects.toMatchObject({ code: '23514' });
      });
    }));
  it('replaces the ticket projection in place without changing values or privileges', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0052_ticket_deadlines.sql';
        for (const file of await readdir(MIGRATIONS_DIR)) {
          if (file.endsWith('.sql') && file < '0052_') {
            await writeFile(join(dir, file), await readFile(join(MIGRATIONS_DIR, file)));
          }
        }
        await migrate(owner, dir);
        await owner`insert into cases(title,severity,opened_at,written_by_kind)
          values ('Undated','info',now(),'system'),('Active','medium',now(),'system'),
            ('Historical','low',now(),'system')`;
        await owner`insert into assets(kind,key,name) values ('repo','sample','Sample')`;
        await owner`insert into findings(asset_id,fingerprint,source,rule_id,title,severity,first_seen_at)
          select id,'item','posture','example','Example','critical',now() from assets`;
        await owner`insert into workflow_ticket_meta(kind,id,labels,due_days)
          select kind,id,array['label'],14 from workflow_tickets where title in ('Active','Example')`;
        await owner`update cases set status='closed',closed_at=now() where title='Historical'`;
        await owner`update findings set status='fixed',resolved_at=now()`;
        await owner`update workflow_policy set critical=3,low=1`;
        // Simulate a legacy resolution with no observed target.
        await owner`update workflow_ticket_meta set closed_target_at=null where kind='case'`;
        await owner`create temporary table original_tickets as select * from workflow_tickets`;
        const relation = () => owner`select oid,relowner,relacl,reloptions from pg_class
          where oid='workflow_tickets'::regclass`;
        const definition = () => owner`select pg_get_viewdef('workflow_tickets'::regclass)`;
        const identity = await relation();
        const original = await definition();
        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0053_rollback_test.sql');
        await writeFile(bad, 'select 1/0');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0053_rollback_test.sql');
        expect(await definition()).toEqual(original);
        await rm(bad);
        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);
        expect(await relation()).toEqual(identity);
        expect(
          await owner`(select * from original_tickets except all select * from workflow_tickets)
          union all (select * from workflow_tickets except all select * from original_tickets)`
        ).toHaveLength(0);
      });
    }));

  it('upgrades 0052 with the Dependabot ledger and nullable observation clock atomically', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const steps = ['0053_dependabot_alerts.sql', '0054_provider_observations.sql'];
        for (const file of await readdir(MIGRATIONS_DIR)) {
          if (file.endsWith('.sql') && file < '0053_')
            await writeFile(join(dir, file), await readFile(join(MIGRATIONS_DIR, file)));
        }
        await migrate(owner, dir);
        await owner`insert into provider_feeds(source,provider,label,configured,created_at,next_attempt_at,
            collected_through,last_ok_at,commit_sha)
          values ('provider-netlify-aaaaaaaaaaaaaaaa','netlify','Website',true,now(),now(),now(),now(),repeat('b',40))`;
        const before = await owner`select * from provider_feeds`;
        const enable =
          () => owner`insert into provider_feeds(source,provider,label,created_at,next_attempt_at)
          values ('provider-dependabot','dependabot','Dependabot',now(),now())`;
        await expect(enable()).rejects.toMatchObject({ code: '23514' });
        for (const step of steps)
          await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0055_rollback_test.sql');
        await writeFile(bad, 'select 1/0');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0055_rollback_test.sql');
        await expect(enable()).rejects.toMatchObject({ code: '23514' });
        expect(await owner`select to_regclass('dependabot_alerts') as name`).toEqual([
          { name: null },
        ]);
        expect(await owner`select * from provider_feeds`).toEqual(before);
        await rm(bad);
        expect(await migrate(owner, dir)).toEqual(steps);
        expect(await migrate(owner, dir)).toEqual([]);
        expect(await owner`select * from provider_feeds`).toEqual(
          before.map((row) => ({ ...row, last_snapshot_at: null }))
        );
        await enable();
        await expect(owner`insert into provider_feeds(source,provider,label,created_at,next_attempt_at)
          values ('provider-other','other','Other',now(),now())`).rejects.toMatchObject({
          code: '23514',
        });
      });
    }));

  it('upgrades 0054 local sessions without exposing the Access binding or revocation clock', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0055_access_sessions.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0055_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);
        await owner`insert into accounts(role,email,display_name)
          values ('member','operator@example.test','Example')`;
        await owner`insert into sessions(account_id,token_hash,expires_at)
          select id,repeat('a',64),now()+interval '1 hour' from accounts`;
        const [account] = await owner`select * from accounts`;
        const [session] = await owner`select * from sessions`;
        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0056_rollback_test.sql');
        await writeFile(bad, 'select 1/0');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0056_rollback_test.sql');
        expect(await owner`select * from accounts`).toEqual([account]);
        expect(await owner`select * from sessions`).toEqual([session]);
        await rm(bad);
        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);
        expect(await owner`select * from accounts`).toEqual([
          { ...account, access_valid_after: null },
        ]);
        expect(await owner`select * from sessions`).toEqual([
          { ...session, access_subject_hash: null },
        ]);
        await expect(
          owner`update sessions set access_subject_hash='plain-subject'`
        ).rejects.toMatchObject({ code: '23514' });
        const [changed] = await owner`update accounts set access_valid_after=now() returning *`;
        const [bound] =
          await owner`update sessions set access_subject_hash=repeat('b',64) returning *`;
        expect(accountFromRow(changed)).toEqual(account);
        expect(sessionFromRow(bound)).toEqual(session);
      });
    }));

  it('restricts Dependabot alert updates to observation fields on a concrete managed feed', () =>
    withRuntimeTestDb(async (app) => {
      const source = 'provider-dependabot-aaaaaaaaaaaaaaaa';
      await app`insert into provider_feeds(source,provider,label,created_at,next_attempt_at)
        values (${source},'dependabot','Sample',now(),now()),
          ('provider-github-aaaaaaaaaaaaaaaa','github','Other',now(),now()),
          ('provider-dependabot','dependabot','Disabled',now(),now())`;
      const observation = new Date('2026-02-03T10:00:00Z');
      await app`update provider_feeds set last_snapshot_at=${observation} where source=${source}`;
      expect(
        await app`select last_snapshot_at,collected_through from provider_feeds where source=${source}`
      ).toEqual([{ last_snapshot_at: observation, collected_through: null }]);
      const insert = (key: string, state = 'fixed') =>
        app`insert into dependabot_alerts(source,number,state,package_name,ecosystem,manifest_path,
            severity,created_at,updated_at,last_seen_at)
          values (${key},1,${state},'demo','npm','package.json','low',now(),now(),now())`;
      await expect(insert('provider-dependabot')).rejects.toMatchObject({ code: '23514' });
      await expect(insert('provider-github-aaaaaaaaaaaaaaaa')).rejects.toMatchObject({
        code: '23514',
      });
      await expect(insert('provider-dependabot-bbbbbbbbbbbbbbbb')).rejects.toMatchObject({
        code: '23503',
      });
      await expect(insert(source, 'open')).rejects.toMatchObject({ code: '23514' });
      await insert(source);
      await expect(insert(source)).rejects.toMatchObject({ code: '23505' });
      await app`update dependabot_alerts set missing=true`;
      expect(await app`select missing from dependabot_alerts`).toEqual([{ missing: true }]);
      for (const column of ['source', 'number', 'created_at']) {
        await expect(
          app`update dependabot_alerts set ${app(column)}=${app(column)}`
        ).rejects.toMatchObject({ code: '42501' });
      }
      await expect(app`truncate dependabot_alerts`).rejects.toMatchObject({ code: '42501' });
      await expect(app`delete from dependabot_alerts`).rejects.toMatchObject({ code: '42501' });
    }));

  it('preserves a dated resolution and pre-existing case evidence through the policy upgrade', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        for (const file of await readdir(MIGRATIONS_DIR)) {
          if (file.endsWith('.sql') && file < '0032_') {
            await writeFile(join(dir, file), await readFile(join(MIGRATIONS_DIR, file)));
          }
        }
        await migrate(owner, dir);
        await owner`insert into assets(kind,key,name) values('repo','demo','Demo')`;
        await owner`insert into findings(asset_id,fingerprint,source,rule_id,severity,title,status,resolved_at)
          select id,'item','scanner','example','high','Sample','fixed',now() from assets`;
        await owner`insert into events(ingest_key,source,actor_kind,at,action,outcome)
          values('example','app','user',now()-interval '16 months','export','success')`;
        await owner`insert into cases(title,severity,written_by_kind,evidence)
          values('Old case','high','system','[{"event_id":1}]')`;
        await owner`insert into events(ingest_key,source,actor_kind,at,action,outcome)
          values('linked','app','user',now()-interval '16 months','export','success')`;
        await owner`insert into hunts(state,started_by_kind,since,until,document,finished_at)
          values('done','system',now()-interval '17 months',now()-interval '15 months','{}',now()-interval '15 months')`;
        await owner`insert into hunt_matches(hunt_id,case_id,severity,first_at,last_at,event_count,sample_event_ids)
          select h.id,c.id,'low',h.since,h.until,1,array[2]::bigint[] from hunts h cross join cases c`;
        await migrate(owner);
        expect(
          await owner`select transition,target_at,reconstructed from report_finding_history order by id`
        ).toEqual(
          ['opened', 'fixed'].map((transition) => ({
            transition,
            target_at: null,
            reconstructed: true,
          }))
        );
        expect(await owner`select public.prune_hunts_batch() as removed`).toEqual([{ removed: 1 }]);
        await owner`select prune_activity_batch()`;
        expect(await owner`select event_id from report_case_events order by event_id`).toEqual([
          { event_id: '1' },
          { event_id: '2' },
        ]);
        expect(await owner`select id from events order by id`).toEqual([{ id: '1' }, { id: '2' }]);
      });
    }));

  it('allows operational writes but reserves DDL, the ledger, evidence holds and history for the owner', () =>
    withRuntimeTestDb(async (app, owner) => {
      expect(await app`select current_user as role`).toEqual([{ role: 'panoptes_app' }]);
      await app`insert into audit_log(actor_kind,capability,outcome) values('system','example','ok')`;
      await app`insert into assets(kind,key,name) values('repo','workspace','Workspace')`;
      await app`update assets set retired_at=now() where key='workspace'`;
      expect(await app`select count(*)::int as n from assets where retired_at is not null`).toEqual(
        [{ n: 1 }]
      );
      await expect(app`create table additional_data(id int)`).rejects.toMatchObject({
        code: '42501',
      });
      await expect(app`create temporary table scratch(id int)`).rejects.toMatchObject({
        code: '42501',
      });
      await expect(app`update events set ip=null where false`).rejects.toMatchObject({
        code: '42501',
      });
      for (const table of [
        'accounts',
        'api_tokens',
        'assets',
        'identities',
        'analysis_items',
        'jobs',
        'detections',
        'case_notes',
        'finding_comments',
        'detection_versions',
        'cases',
        'alerts',
        'response_actions',
        'events',
        'hunts',
        'hunt_matches',
        'findings',
        'audit_log',
        'schema_migrations',
        'report_case_events',
        'report_retention_runs',
        'report_finding_history',
      ]) {
        await expect(app`delete from ${app(table)} where false`, table).rejects.toMatchObject({
          code: '42501',
        });
      }
      await expect(app`update report_retention_runs set complete=false`).rejects.toMatchObject({
        code: '42501',
      });
      await expect(
        app`insert into schema_migrations(name,sha256) values('unknown','unknown')`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(app`update audit_log set args='{}'`).rejects.toMatchObject({ code: '42501' });
      await expect(owner`update audit_log set args='{}'`).rejects.toThrow('append-only');
      await expect(owner`delete from audit_log`).rejects.toThrow('append-only');
      await expect(owner`truncate audit_log`).rejects.toThrow('append-only');
      expect(await app`select capability from audit_log`).toEqual([{ capability: 'example' }]);
    }));

  it('allows only scoped roles and typed application records', () =>
    withRuntimeTestDb(async (app) => {
      await expect(
        app`insert into assets(kind,key,name) values('invalid','example','Example')`
      ).rejects.toMatchObject({ code: '23514' });
      await expect(
        app`insert into analysis_items(kind,subject_id) values('invalid',gen_random_uuid())`
      ).rejects.toMatchObject({ code: '23514' });
      await expect(app`insert into events(ingest_key,source,actor_kind,at,action,outcome)
        values('sample','example','system',now(),'export','invalid')`).rejects.toMatchObject({
        code: '23514',
      });
      expect(
        await app`select unique_scopes(array['read','read']) as duplicate,
        unique_scopes(array['investigate','read']) as valid,unique_scopes(array[null,'read']) as missing`
      ).toEqual([{ duplicate: false, valid: true, missing: false }]);
    }));

  it('returns only local reference data when an address matches a documented example range', () =>
    withRuntimeTestDb(async (app, owner) => {
      await owner`insert into address_ranges(first_ip,last_ip,country,asn,asn_name)
        values('192.0.2.0','192.0.2.255','US',64512,'Example')`;
      await owner`insert into address_sources(source,last_run_at,last_outcome,last_ok_at)
        values('iptoasn',now(),'ok',now())`;
      await owner`insert into address_list_entries(source,network,list)
        values('tor_exit','192.0.2.0/24','tor_exit')`;
      expect(await app`select * from address_intel('192.0.2.254')`).toEqual([
        { country: 'US', asn: 64512, asn_name: 'Example', lists: ['tor_exit'], looked: true },
      ]);
      expect(await app`select * from address_intel('198.51.100.1')`).toEqual([
        { country: null, asn: null, asn_name: null, lists: [], looked: true },
      ]);
    }));

  it('rejects missing initialization input before changing the database', () =>
    withEmptyTestDb(async (db) => {
      await expect(prepareDatabase(db, '')).rejects.toThrow('application password');
      expect(await db`select to_regclass('schema_migrations') as ledger`).toEqual([
        { ledger: null },
      ]);
    }));

  it('grants direct deletion only to expiring, removable or derived records', () =>
    withRuntimeTestDb(async (app) => {
      const rows = await app<{ name: string }[]>`select c.relname as name
        from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid=c.relnamespace
        where n.nspname='public' and c.relkind='r' and has_table_privilege(c.oid,'DELETE')
        order by c.relname`;
      expect(rows.map((r) => r.name)).toEqual([
        'account_passkeys',
        'account_passwords',
        'activity_state',
        'address_list_entries',
        'address_ranges',
        'alert_sink_secrets',
        'baselines',
        'ciem_access_entries',
        'cve_review_marks',
        'data_classifications',
        'domains',
        'eol_cycles',
        'graph_target_marks',
        'identity_risk',
        'image_refs',
        'inbox_health',
        'intel_matches',
        'inventory_items',
        'model_provider_secrets',
        'oidc_client_secrets',
        'oidc_settings',
        'pqc_crypto_assets',
        'redteam_scope_rules',
        'reference_list_entries',
        'repos',
        'saved_event_views',
        'sessions',
        'signin_links',
        'webauthn_challenges',
      ]);
    }));

  it('upgrades 0055 with model use off, capped and atomic', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0056_model_spend.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0056_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);
        await owner`insert into accounts(role,email,display_name)
          values ('admin','operator@example.test','Example')`;
        const accounts = await owner`select * from accounts`;
        const tables = () => owner`select to_regclass('model_settings') as settings,
          to_regclass('model_calls') as calls`;
        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0057_rollback_test.sql');
        await writeFile(bad, 'select 1/0');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0057_rollback_test.sql');
        expect(await tables()).toEqual([{ settings: null, calls: null }]);
        await rm(bad);
        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);
        expect(await owner`select * from accounts`).toEqual(accounts);
        expect(await owner`select * from model_settings`).toEqual([
          {
            singleton: true,
            revision: 1,
            enabled: false,
            monthly_cap_micros: 100_000_000,
            daily_cap_micros: 10_000_000,
            profiles: {},
            hold_releases: {},
            key_present: false,
            key_seen_at: null,
            key_check: null,
            key_checked_at: null,
            key_limit_micros: null,
            key_limit_reset: null,
            key_usage_month_micros: null,
            key_usage_day_micros: null,
            changed_by: null,
            changed_at: null,
          },
        ]);
        expect(await owner`select count(*)::int as n from model_calls`).toEqual([{ n: 0 }]);
        await expect(
          owner`insert into model_settings(singleton) values (true)`
        ).rejects.toMatchObject({ code: '23505' });
        for (const change of [
          owner`update model_settings set daily_cap_micros=monthly_cap_micros+1`,
          // One hundred dollars a month is the ceiling. Raising it is a deliberate migration.
          owner`update model_settings set monthly_cap_micros=100000001`,
          owner`update model_settings set daily_cap_micros=-1`,
          owner`update model_settings set profiles='[]'`,
          owner`update model_settings set hold_releases='[]'`,
          owner`update model_settings set key_check='unknown'`,
        ])
          await expect(change).rejects.toMatchObject({ code: '23514' });
        await owner`update model_settings set monthly_cap_micros=100000000,
          daily_cap_micros=100000000`;
        // The hold check and the spend sum each read a partial index, so refusals and
        // released calls do not grow either scan.
        const indexes = await owner<{ indexname: string; indexdef: string }[]>`
          select indexname,indexdef from pg_indexes where tablename='model_calls'`;
        const definition = (name: string) =>
          indexes.find((index) => index.indexname === name)?.indexdef ?? '';
        expect(definition('model_calls_held')).toMatch(
          /\(profile, finished_at\) WHERE .*state = 'settled'.*error_class = ANY/
        );
        // The index covers exactly the classes that hold a profile, no more and no fewer.
        const held = definition('model_calls_held').split('error_class')[1] ?? '';
        expect([...held.matchAll(/'([a-z_]+)'::text/g)].map((match) => match[1]).sort()).toEqual(
          [...MODEL_HOLD_ERRORS].sort()
        );
        expect(definition('model_calls_spend')).toMatch(
          /\(reserved_at\) WHERE .*state = ANY .*reserved.*settled/
        );
      });
    }));

  it('lets the runtime role reserve and settle model calls without rewriting or erasing them', () =>
    withRuntimeTestDb(async (app) => {
      expect(await app`select enabled from model_settings`).toEqual([{ enabled: false }]);
      await app`update model_settings set monthly_cap_micros=5000000,daily_cap_micros=1000000`;
      await expect(app`insert into model_settings(singleton) values (true)`).rejects.toMatchObject({
        code: '42501',
      });
      await expect(app`delete from model_settings`).rejects.toMatchObject({ code: '42501' });
      const reserve = (state: string, extra: Record<string, unknown> = {}) => {
        const row = {
          profile: 'triage',
          purpose: 'job:sample',
          router: 'auto',
          requested_models: ['vendor/model'],
          state,
          reserved_micros: 500,
          actor_kind: 'system',
          reserved_at: new Date('2026-12-05T12:00:00Z'),
          ...extra,
        };
        return app<{ id: string }[]>`insert into model_calls ${app(row)} returning id`;
      };
      const [call] = await reserve('reserved');
      if (!call) throw new Error('Expected a reservation');
      await app`update model_calls set state='settled',cost_micros=120,cost_source='reported',
        model_used='vendor/model',tokens_in=10,tokens_out=2,tokens_cached=0,
        provider_request_id='gen-sample',error_class=null,finished_at=now() where id=${call.id}`;
      expect(await app`select state,cost_micros from model_calls`).toEqual([
        { state: 'settled', cost_micros: 120 },
      ]);
      for (const column of [
        'id',
        'profile',
        'purpose',
        'router',
        'requested_models',
        'reserved_micros',
        'actor_kind',
        'actor_id',
        'reserved_at',
      ]) {
        await expect(
          app`update model_calls set ${app(column)}=${app(column)}`,
          column
        ).rejects.toMatchObject({ code: '42501' });
      }
      await expect(app`delete from model_calls`).rejects.toMatchObject({ code: '42501' });
      await expect(app`truncate model_calls`).rejects.toMatchObject({ code: '42501' });
      for (const invalid of [
        reserve('settled'),
        reserve('reserved', { finished_at: new Date() }),
        reserve('failed'),
        reserve('reserved', { purpose: 'two words' }),
        reserve('reserved', { requested_models: [] }),
        reserve('reserved', { reserved_micros: -1 }),
        reserve('reserved', { profile: 'other' }),
        reserve('reserved', { cost_micros: 1 }),
      ])
        await expect(invalid).rejects.toMatchObject({ code: '23514' });
    }));

  it('lets the runtime role record a model call outcome once, and lower an abandoned one', () =>
    withRuntimeTestDb(async (app) => {
      const reserve = async () => {
        const [row] = await app<{ id: string }[]>`insert into model_calls
          (profile,purpose,router,requested_models,state,reserved_micros,actor_kind,reserved_at)
          values ('triage','job:sample','auto',array['vendor/model'],'reserved',500,'system',now())
          returning id`;
        if (!row) throw new Error('Expected a reservation');
        return row.id;
      };
      const refusedOnce = (change: Promise<unknown>, label: string) =>
        expect(change, label).rejects.toMatchObject({
          message: 'a model call records its outcome once',
        });
      const abandon = (id: string) =>
        app`update model_calls set state='settled',cost_micros=reserved_micros,cost_source='bound',
          error_class='abandoned',finished_at=now() where id=${id}`;
      const late = (id: string, cost: number, error: string | null = null) =>
        app`update model_calls set cost_micros=${cost},cost_source='reported',
          error_class=${error},model_used='vendor/model' where id=${id} returning id`;

      // A reservation stays untouched until its outcome is written.
      const open = await reserve();
      await refusedOnce(
        app`update model_calls set model_used='vendor/model' where id=${open}`,
        'open'
      );

      // A reported outcome is final: it cannot be failed, zeroed, lowered or reopened.
      const settled = await reserve();
      await app`update model_calls set state='settled',cost_micros=120,cost_source='reported',
        finished_at=now() where id=${settled}`;
      for (const [label, change] of [
        [
          'fail',
          app`update model_calls set state='failed',cost_micros=null,cost_source=null,
          error_class='timeout' where id=${settled}`,
        ],
        ['zero', app`update model_calls set cost_micros=0 where id=${settled}`],
        ['lower', app`update model_calls set cost_micros=119 where id=${settled}`],
        [
          'reopen',
          app`update model_calls set state='reserved',cost_micros=null,cost_source=null,
          finished_at=null where id=${settled}`,
        ],
      ] as const)
        await refusedOnce(change, label);

      // Failed, released and bound-settled outcomes are final as well.
      for (const state of ['failed', 'released']) {
        const id = await reserve();
        await app`update model_calls set state=${state},error_class='timeout',finished_at=now()
          where id=${id}`;
        await refusedOnce(
          app`update model_calls set state='settled',cost_micros=1,cost_source='reported'
            where id=${id}`,
          state
        );
      }
      const lost = await reserve();
      await app`update model_calls set state='settled',cost_micros=reserved_micros,
        cost_source='bound',error_class='timeout',finished_at=now() where id=${lost}`;
      await refusedOnce(late(lost, 1), 'bound');

      // An abandoned call may take the cost of an answer that arrives late, once.
      const lowered = await reserve();
      await abandon(lowered);
      await refusedOnce(app`update model_calls set cost_micros=0 where id=${lowered}`, 'zeroed');
      await refusedOnce(
        app`update model_calls set state='failed',cost_micros=null,cost_source=null where id=${lowered}`,
        'abandoned to failed'
      );
      expect(await late(lowered, 120)).toHaveLength(1);
      await refusedOnce(late(lowered, 1), 'second late answer');
      // A late cost above the bound is accepted only as the anomaly that holds the profile.
      const raised = await reserve();
      await abandon(raised);
      await refusedOnce(late(raised, 501), 'raised');
      expect(await late(raised, 501, 'cost_over_bound')).toHaveLength(1);
      // S1: a late answer naming an off-list model without a reported cost keeps the bound
      // and records the hold anomaly once, refusing any lower cost or second write.
      const offList = await reserve();
      await abandon(offList);
      await refusedOnce(
        app`update model_calls set cost_micros=499,cost_source='bound',
          error_class='unexpected_model',model_used='vendor/other' where id=${offList}`,
        'bound anomaly lowered'
      );
      await refusedOnce(
        app`update model_calls set cost_source='bound',error_class='timeout',
          model_used='vendor/other' where id=${offList}`,
        'bound non-anomaly'
      );
      expect(
        await app`update model_calls set cost_source='bound',error_class='unexpected_model',
          model_used='vendor/other' where id=${offList} returning id`
      ).toHaveLength(1);
      await refusedOnce(
        app`update model_calls set cost_source='reported',cost_micros=100,error_class=null
          where id=${offList}`,
        'second write after bound anomaly'
      );
      expect(
        await app`select cost_micros,cost_source,error_class from model_calls
          where id in (${lowered},${raised},${offList}) order by cost_micros`
      ).toEqual([
        { cost_micros: 120, cost_source: 'reported', error_class: null },
        { cost_micros: 500, cost_source: 'bound', error_class: 'unexpected_model' },
        { cost_micros: 501, cost_source: 'reported', error_class: 'cost_over_bound' },
      ]);
    }));

  it('upgrades 0056 with server investigator runs and security searches atomically', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0058_server_investigator.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0058_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);
        const [account] = await owner<{ id: string }[]>`
          insert into accounts(role,email,display_name)
          values ('member','operator@example.test','Operator') returning id`;
        const [token] = await owner<{ id: string }[]>`
          insert into api_tokens(owner_account_id,name,prefix,token_hash,scopes,expires_at)
          values (${account!.id},'Runner','abcd1234',repeat('a',64),array['investigate'],now()+interval '1 day')
          returning id`;
        const [caseRow] = await owner<{ id: string }[]>`
          insert into cases(title,severity,written_by_kind)
          values ('Open case','high','system') returning id`;
        const [item] = await owner<{ id: string }[]>`
          insert into analysis_items(kind,subject_id) values ('case',${caseRow!.id}) returning id`;
        await owner`insert into investigator_runs(item_id,case_id,runner_id,evidence_hash,started_at,outcome)
          values (${item!.id},${caseRow!.id},${token!.id},'hash-1',now(),'draft')`;

        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0059_rollback_test.sql');
        await writeFile(bad, 'select 1/0');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0059_rollback_test.sql');
        expect(await owner`select to_regclass('security_searches') as searches`).toEqual([
          { searches: null },
        ]);
        await rm(bad);
        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        // Existing Codex run is preserved with runner_kind = 'codex' and model_call_id = null.
        expect(
          await owner`select runner_kind,runner_id,model_call_id from investigator_runs`
        ).toEqual([{ runner_kind: 'codex', runner_id: token!.id, model_call_id: null }]);

        const [call] = await owner<{ id: string }[]>`
          insert into model_calls(profile,purpose,router,requested_models,state,reserved_micros,actor_kind,reserved_at)
          values ('investigation','case:sample','pinned',array['vendor/model'],'reserved',100,'system',now())
          returning id`;
        // Server model_provider runs accept null runner_id and optional model_call_id.
        await owner`insert into investigator_runs
          (item_id,case_id,runner_id,runner_kind,model_call_id,evidence_hash,started_at,outcome)
          values (${item!.id},${caseRow!.id},null,'model_provider',${call!.id},'hash-2',now(),'draft')`;

        // Check constraints reject inconsistent runner_kind / runner_id / model_call_id combinations.
        for (const badRun of [
          owner`insert into investigator_runs(item_id,case_id,runner_id,runner_kind,evidence_hash,started_at,outcome)
            values (${item!.id},${caseRow!.id},null,'codex','h',now(),'draft')`,
          owner`insert into investigator_runs(item_id,case_id,runner_id,runner_kind,model_call_id,evidence_hash,started_at,outcome)
            values (${item!.id},${caseRow!.id},${token!.id},'codex',${call!.id},'h',now(),'draft')`,
          owner`insert into investigator_runs(item_id,case_id,runner_id,runner_kind,evidence_hash,started_at,outcome)
            values (${item!.id},${caseRow!.id},${token!.id},'model_provider','h',now(),'draft')`,
          owner`insert into security_searches(account_id,question,state,created_at)
            values (${account!.id},'   ','queued',now())`,
          owner`insert into security_searches(account_id,question,state,mode,plan,created_at,finished_at)
            values (${account!.id},'open findings','done','fallback','{}',now(),now())`,
          owner`insert into security_searches(account_id,question,state,mode,fallback_reason,plan,created_at,finished_at)
            values (${account!.id},'open findings','done','model','switched_off','{}',now(),now())`,
        ])
          await expect(badRun).rejects.toMatchObject({ code: '23514' });
      });
    }));

  it('prevents runtime role from deleting or truncating security_searches', () =>
    withRuntimeTestDb(async (app) => {
      await expect(app`delete from security_searches`).rejects.toMatchObject({ code: '42501' });
      await expect(app`truncate security_searches`).rejects.toMatchObject({ code: '42501' });
    }));

  it('upgrades to 0062_deep_audit atomically and preserves deep audit history from deletion', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0062_deep_audit.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0062_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);
        const tables = () =>
          owner`select to_regclass('deep_audit_runs') as runs,
            to_regclass('deep_audit_units') as units,
            to_regclass('deep_audit_findings') as findings`;
        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0063_rollback_test.sql');
        await writeFile(bad, 'select 1/0');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0063_rollback_test.sql');
        expect(await tables()).toEqual([{ runs: null, units: null, findings: null }]);
        await rm(bad);
        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);
      });
    }));

  it('enforces deep audit constraints and keeps deep audit tables non-deletable for panoptes_app', () =>
    withRuntimeTestDb(async (app) => {
      const [run] = await app<{ id: string }[]>`
        insert into deep_audit_runs (repo, branch, commit, mode, budget_micros, skill_commit, skill_version)
        values ('demo/app', 'staging', ${'a'.repeat(40)}, 'unit', 5000000,
                ${DEEP_AUDIT_SKILL_COMMIT}, ${DEEP_AUDIT_SKILL_VERSION})
        returning id`;
      if (!run) throw new Error('Expected run row');
      const [call] = await app<{ id: string }[]>`
        insert into model_calls (profile, purpose, router, requested_models, state, reserved_micros, actor_kind, reserved_at)
        values ('audit_review', 'audit:unit', 'pinned', array['anthropic/claude-opus-5.5'], 'reserved', 350000, 'system', now())
        returning id`;
      if (!call) throw new Error('Expected model call row');
      await app`
        insert into deep_audit_units (run_id, unit_id, files, risk_score, risk_reasons, blob_hash, status, model_call_id)
        values (${run.id}, 'u001', ${app.json(['src/auth.ts'])}, 85, ${app.json(['auth_code'])},
                ${'b'.repeat(64)}, 'reviewed', ${call.id})`;
      await app`
        insert into deep_audit_findings (run_id, unit_id, finding_id, verdict, severity, confidence,
          title, file_path, evidence, model_call_id)
        values (${run.id}, 'u001', null, 'refuted', 'medium', 'high',
                'Check verified safe', 'src/auth.ts', ${app.json({ reason: 'Guard present' })}, ${call.id})`;

      for (const table of ['deep_audit_runs', 'deep_audit_units', 'deep_audit_findings']) {
        await expect(app`delete from ${app(table)}`, table).rejects.toMatchObject({
          code: '42501',
        });
        await expect(app`truncate ${app(table)}`, table).rejects.toMatchObject({ code: '42501' });
      }
      await expect(
        app`insert into deep_audit_runs (repo, branch, mode, budget_micros, skill_commit, skill_version)
            values ('demo/app', 'main', 'unit', 100000001, ${DEEP_AUDIT_SKILL_COMMIT}, ${DEEP_AUDIT_SKILL_VERSION})`
      ).rejects.toMatchObject({ code: '23514' });
      await expect(
        app`insert into deep_audit_findings (run_id, unit_id, verdict, severity, confidence,
              title, file_path, model_call_id)
            values (${run.id}, 'u999', 'confirmed', 'high', 'high', 'Missing unit', 'src/a.ts', ${call.id})`
      ).rejects.toMatchObject({ code: '23503' });
    }));

  it('upgrades to 0064 atomically with model_provider_secrets, panoptes_scanner and scan_jobs index', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0064_scanner_hardening_and_model_keys.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0064_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);
        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0065_rollback_test.sql');
        await writeFile(bad, 'select 1/0');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0065_rollback_test.sql');
        expect(await owner`select to_regclass('model_provider_secrets') as secrets`).toEqual([
          { secrets: null },
        ]);
        await rm(bad);
        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        const indexes = await owner<{ indexname: string; indexdef: string }[]>`
          select indexname, indexdef from pg_indexes where tablename = 'scan_jobs'`;
        const repoIdx = indexes.find((idx) => idx.indexname === 'scan_jobs_kind_repo_created_idx');
        expect(repoIdx?.indexdef).toMatch(
          /\(kind, \(\(payload ->> 'repo'::text\)\), created_at DESC\)/
        );

        // model_provider_secrets checks enforce exact IV/tag/fingerprint lengths and provider name.
        const iv = Buffer.alloc(12, 1);
        const ct = Buffer.alloc(32, 2);
        const tag = Buffer.alloc(16, 3);
        const fp = 'a'.repeat(64);
        await owner`
          insert into model_provider_secrets
            (provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint, updated_at)
          values ('openrouter', 1, ${iv}, ${ct}, ${tag}, 'sk-or-v1-...1234', ${fp}, now())`;
        for (const badRow of [
          owner`insert into model_provider_secrets
            (provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint, updated_at)
            values ('other', 1, ${iv}, ${ct}, ${tag}, 'sk-or-v1-...1234', ${fp}, now())`,
          owner`update model_provider_secrets set iv = ${Buffer.alloc(8, 1)}`,
          owner`update model_provider_secrets set auth_tag = ${Buffer.alloc(8, 1)}`,
          owner`update model_provider_secrets set key_fingerprint = 'short'`,
        ]) {
          await expect(badRow).rejects.toMatchObject({ code: '23514' });
        }
      });
    }));

  it('enforces least-privilege panoptes_scanner grants with zero access to identity tables', () =>
    withScannerTestDb(async (scanner, owner) => {
      expect(await scanner`select current_user as role`).toEqual([{ role: 'panoptes_scanner' }]);

      // Seed identity rows as owner so permission checks prove table denial (not empty tables).
      const [acct] = await owner<{ id: string }[]>`
        insert into accounts (role, email, display_name)
        values ('admin', 'scanner-role-check@example.test', 'Admin')
        returning id`;
      if (!acct) throw new Error('Expected account fixture');

      // Zero privileges on accounts, sessions, signin_links, api_tokens, and local credential tables.
      for (const table of [
        'accounts',
        'account_passwords',
        'account_passkeys',
        'webauthn_challenges',
        'oidc_settings',
        'oidc_client_secrets',
        'sessions',
        'signin_links',
        'api_tokens',
      ]) {
        await expect(
          scanner`select * from ${scanner(table)} limit 1`,
          `${table} select`
        ).rejects.toMatchObject({
          code: '42501',
        });
        await expect(
          scanner`delete from ${scanner(table)} where false`,
          `${table} delete`
        ).rejects.toMatchObject({
          code: '42501',
        });
      }

      // No DDL or temporary table creation.
      await expect(scanner`create table scanner_bad(id int)`).rejects.toMatchObject({
        code: '42501',
      });
      await expect(scanner`create temporary table scanner_tmp(id int)`).rejects.toMatchObject({
        code: '42501',
      });

      // model_provider_secrets is SELECT-only; model_settings is SELECT-only; audit_log is INSERT-only.
      const iv = Buffer.alloc(12, 1);
      const ct = Buffer.alloc(32, 2);
      const tag = Buffer.alloc(16, 3);
      const fp = 'b'.repeat(64);
      await owner`
        insert into model_provider_secrets
          (provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint, updated_at)
        values ('openrouter', 1, ${iv}, ${ct}, ${tag}, 'sk-or-v1-...9999', ${fp}, now())`;
      expect(await scanner`select provider, key_masked from model_provider_secrets`).toEqual([
        { provider: 'openrouter', key_masked: 'sk-or-v1-...9999' },
      ]);
      await expect(
        scanner`delete from model_provider_secrets where provider = 'openrouter'`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(
        scanner`update model_provider_secrets set key_masked = 'sk-or-v1-...0000'`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(scanner`update model_settings set enabled = true`).rejects.toMatchObject({
        code: '42501',
      });
      await expect(scanner`select * from audit_log limit 1`).rejects.toMatchObject({
        code: '42501',
      });
      await scanner`
        insert into audit_log (actor_kind, capability, outcome)
        values ('system', 'scanner.check', 'ok')`;

      // Real scanner operations succeed as panoptes_scanner, including high-severity findings
      // (which fire inbox_on_write, workflow_track and zz_report_transition triggers).
      const [repo] = await owner<{ id: string }[]>`
        insert into repos (name, url, branches)
        values ('demo/app', 'https://github.com/demo/app.git', array['main'])
        returning id`;
      if (!repo) throw new Error('Expected repo fixture');
      await scanner`update repos set sync_state = '{"main":{"complete":true}}'::jsonb where id = ${repo.id}`;
      await scanner`
        insert into inventory_items (repo_id, branch, commit_sha, ecosystem, kind, package, version, source_path)
        values (${repo.id}, 'main', ${'a'.repeat(40)}, 'npm', 'dependency', 'zod', '4.6.7', 'package.json')`;
      await scanner`delete from inventory_items where repo_id = ${repo.id}`;

      const [asset] = await scanner<{ id: string }[]>`
        insert into assets (kind, key, name)
        values ('repo', 'repo:demo/app', 'demo/app')
        returning id`;
      if (!asset) throw new Error('Expected asset fixture');
      const [finding] = await scanner<{ id: string }[]>`
        insert into findings (asset_id, fingerprint, source, rule_id, severity, title)
        values (${asset.id}, 'fp-scanner-role-1', 'scanner', 'panoptes:test', 'critical', 'Critical scanner finding')
        returning id`;
      if (!finding) throw new Error('Expected finding fixture');
      await scanner`update findings set status = 'fixed', resolved_at = now() where id = ${finding.id}`;
      await scanner`
        insert into finding_comments (finding_id, author_kind, body)
        values (${finding.id}, 'system', 'Closed by scanner')`;

      // Inbox notification was still created via SECURITY DEFINER trigger without accounts grant,
      // and inbox_publish/inbox_notify/inbox_on_write pin search_path = pg_catalog while direct
      // inbox_publish remains denied to panoptes_scanner.
      expect(
        await owner<{ n: number }[]>`
          select count(*)::int as n from inbox_recipients where account_id = ${acct.id}`
      ).toEqual([{ n: 1 }]);
      const inboxFns = await owner<
        { proname: string; prosecdef: boolean; proconfig: string[] | null }[]
      >`
        select proname, prosecdef, proconfig
        from pg_catalog.pg_proc
        where pronamespace = 'public'::regnamespace
          and proname in ('inbox_publish', 'inbox_notify', 'inbox_on_write')
        order by proname`;
      expect(inboxFns).toEqual([
        { proname: 'inbox_notify', prosecdef: false, proconfig: ['search_path=pg_catalog'] },
        { proname: 'inbox_on_write', prosecdef: true, proconfig: ['search_path=pg_catalog'] },
        { proname: 'inbox_publish', prosecdef: false, proconfig: ['search_path=pg_catalog'] },
      ]);
      await expect(
        scanner`select public.inbox_publish('finding', gen_random_uuid(), 'finding', ${finding.id}::uuid, 'high', now())`
      ).rejects.toMatchObject({ code: '42501' });

      // Identity upsert + risk recomputation privileges work for monitor.collect, while alerts
      // and detections remain read-only for panoptes_scanner.
      const [det] = await owner<{ id: string }[]>`
        insert into detections (key, title, severity, definition, created_by)
        values ('scanner_risk_test', 'Scanner risk test', 'critical', '{"threshold":1}'::jsonb, 'system')
        returning id`;
      if (!det) throw new Error('Expected detection fixture');
      await owner`
        insert into alerts (detection_id, severity, actor_kind, actor_id, event_count, first_event_at, last_event_at)
        values (${det.id}, 'critical', 'user', 'usr-risk-1', 1, now(), now())`;
      await scanner`
        insert into identities (kind, external_id, display_name, team_admin)
        values ('user', 'usr-risk-1', 'Risk User', true)`;
      expect(
        await scanner<{ key: string }[]>`
          select a.actor_kind || ':' || a.actor_id as key
          from alerts a
          join detections d on d.id = a.detection_id
          left join identities i on i.kind = a.actor_kind and i.external_id = a.actor_id
          where d.key = 'scanner_risk_test'`
      ).toEqual([{ key: 'user:usr-risk-1' }]);
      await scanner`
        insert into identity_risk (identity_key, score, contributions, computed_at, above_threshold)
        values ('user:usr-risk-1', 50, '[]'::jsonb, now(), true)
        on conflict (identity_key) do update set score = excluded.score`;
      await scanner`delete from identity_risk where identity_key = 'user:usr-risk-1'`;
      await expect(scanner`delete from alerts where false`).rejects.toMatchObject({
        code: '42501',
      });
      await expect(scanner`delete from detections where false`).rejects.toMatchObject({
        code: '42501',
      });

      // Model call reservation & settlement work for deep audit, while deleting fails.
      const [call] = await scanner<{ id: string }[]>`
        insert into model_calls (profile, purpose, router, requested_models, state, reserved_micros, actor_kind, reserved_at)
        values ('audit_review', 'audit:unit', 'pinned', array['anthropic/claude-opus-5.5'], 'reserved', 1000, 'system', now())
        returning id`;
      if (!call) throw new Error('Expected model call');
      await scanner`
        update model_calls set state = 'settled', cost_micros = 250, cost_source = 'reported',
          model_used = 'anthropic/claude-opus-5.5', finished_at = now()
        where id = ${call.id}`;
      await expect(scanner`delete from model_calls`).rejects.toMatchObject({ code: '42501' });

      // panoptes_scanner cannot delete scan_jobs directly OR execute prune_scan_jobs_batch.
      await expect(scanner`delete from scan_jobs`).rejects.toMatchObject({ code: '42501' });
      await expect(
        scanner`select prune_scan_jobs_batch(now() - interval '30 days', 10)`
      ).rejects.toMatchObject({ code: '42501' });

      // panoptes_scanner has zero access to security_searches or prune_security_searches_batch,
      // and can still execute enrich_event_addresses (returning 0 on null/non-positive limits).
      await expect(scanner`select * from security_searches limit 1`).rejects.toMatchObject({
        code: '42501',
      });
      await expect(
        scanner`select prune_security_searches_batch(now() - interval '30 days', 10)`
      ).rejects.toMatchObject({ code: '42501' });
      expect(await scanner`select * from enrich_event_addresses(null)`).toEqual([
        { enriched: 0, not_enrichable: 0 },
      ]);
      expect(await scanner`select * from enrich_event_addresses(0)`).toEqual([
        { enriched: 0, not_enrichable: 0 },
      ]);

      // Round 3 least-privilege panoptes_scanner grants:
      // - finding_remediation_briefs: zero access (alongside identity/credential tables).
      await expect(scanner`select * from finding_remediation_briefs limit 1`).rejects.toMatchObject(
        { code: '42501' }
      );
      await expect(
        scanner`
          insert into finding_remediation_briefs
            (finding_id, evidence_hash, brief, created_by_kind)
          values (${finding.id}, ${'a'.repeat(64)}, '{}'::jsonb, 'system')`
      ).rejects.toMatchObject({ code: '42501' });

      // - finding_suppressions: SELECT + UPDATE (hit_count, last_hit_at) ONLY.
      const [supp] = await owner<{ id: string }[]>`
        insert into finding_suppressions
          (name, repo_name, source, rule_pattern, path_glob, action, reason, expires_at, created_by)
        values (
          'Fixture noise', 'panoptes', 'scanner', 'gitleaks:*', 'fixtures/**',
          'suppress_at_scan', 'Parser test fixture data', now() + interval '30 days', ${acct.id}
        )
        returning id`;
      if (!supp) throw new Error('Expected suppression fixture');
      expect(
        await scanner<{ id: string }[]>`
          select id from finding_suppressions where id = ${supp.id}`
      ).toEqual([{ id: supp.id }]);
      await scanner`
        update finding_suppressions set hit_count = hit_count + 1, last_hit_at = now()
        where id = ${supp.id}`;
      await expect(
        scanner`update finding_suppressions set allow_critical = true where id = ${supp.id}`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(
        scanner`update finding_suppressions set revoked_at = now() where id = ${supp.id}`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(
        scanner`delete from finding_suppressions where id = ${supp.id}`
      ).rejects.toMatchObject({ code: '42501' });

      // - deployed_commits: SELECT only.
      await owner`
        insert into deployed_commits (repo_name, environment, commit_sha, provider, deployed_at)
        values ('acme/app', 'production', ${'a'.repeat(40)}, 'netlify', now())`;
      expect(
        await scanner<{ environment: string }[]>`
          select environment from deployed_commits where repo_name = 'acme/app'`
      ).toEqual([{ environment: 'production' }]);
      await expect(
        scanner`
          insert into deployed_commits (repo_name, environment, commit_sha, provider, deployed_at)
          values ('acme/app', 'staging', ${'b'.repeat(40)}, 'github', now())`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(
        scanner`update deployed_commits set commit_sha = ${'c'.repeat(40)}`
      ).rejects.toMatchObject({ code: '42501' });

      // - desktop_release_feeds: SELECT + UPDATE status/snapshot columns ONLY;
      //   desktop_release_checks: SELECT + INSERT only (append-only).
      const [feed] = await owner<{ id: string }[]>`
        insert into desktop_release_feeds (app_key, repo_name, tag_prefix, feed_base_url, manifest_files)
        values (
          'acme-desktop', 'acme/app', 'acme-desktop-v',
          'https://downloads.example.com/acme-desktop/latest',
          array['latest-mac.yml', 'latest.yml']
        )
        returning id`;
      if (!feed) throw new Error('Expected inserted desktop feed');
      expect(
        await scanner<{ id: string }[]>`
          select id from desktop_release_feeds where app_key = 'acme-desktop'`
      ).toEqual([{ id: feed.id }]);
      await scanner`
        update desktop_release_feeds
        set last_checked_at = now(), last_version = '1.2.3', last_status = 'ok',
            last_snapshot = '{"version":"1.2.3"}'::jsonb, updated_at = now()
        where id = ${feed.id}`;
      await expect(
        scanner`update desktop_release_feeds set feed_base_url = 'https://evil.example' where id = ${feed.id}`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(
        scanner`update desktop_release_feeds set enabled = false where id = ${feed.id}`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(
        scanner`delete from desktop_release_feeds where id = ${feed.id}`
      ).rejects.toMatchObject({ code: '42501' });
      const [checkRow] = await scanner<{ id: string }[]>`
        insert into desktop_release_checks (feed_id, status, live_version, github_release_tag)
        values (${feed.id}, 'ok', '1.2.3', 'acme-desktop-v1.2.3')
        returning id`;
      if (!checkRow) throw new Error('Expected desktop check row');
      expect(
        await scanner<{ status: string }[]>`
          select status from desktop_release_checks where id = ${checkRow.id}`
      ).toEqual([{ status: 'ok' }]);
      await expect(
        scanner`update desktop_release_checks set status = 'drifted' where id = ${checkRow.id}`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(
        scanner`delete from desktop_release_checks where id = ${checkRow.id}`
      ).rejects.toMatchObject({ code: '42501' });
    }));

  it('upgrades to 0065 atomically with indexes, file_key_present backfill, enrich guard, bound anomalies and search pruning', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0065_audit_hardening_and_indexes.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0065_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);
        // Existing installation with a mounted secret file (key_present = true, no UI key row).
        await owner`update model_settings set key_present = true`;
        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0066_rollback_test.sql');
        await writeFile(bad, 'select 1/0');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0066_rollback_test.sql');
        expect(
          await owner`
            select column_name from information_schema.columns
            where table_schema = 'public' and table_name = 'model_settings'
              and column_name = 'file_key_present'`
        ).toEqual([]);
        await rm(bad);
        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        // Mounted file key was backfilled without needing a worker tick first.
        expect(await owner`select key_present, file_key_present from model_settings`).toEqual([
          { key_present: true, file_key_present: true },
        ]);

        // All Round 2 performance and retention indexes are installed.
        const indexes = await owner<{ indexname: string }[]>`
          select indexname from pg_catalog.pg_indexes
          where schemaname = 'public'
            and indexname in (
              'intel_matches_open_finding_idx',
              'ciem_access_overly_repo_idx',
              'data_classifications_exposed_idx',
              'chains_open_steps_gin_idx',
              'events_intel_truncated_pending_idx',
              'security_searches_finished_prune_idx'
            )
          order by indexname`;
        expect(indexes.map((r) => r.indexname)).toEqual([
          'chains_open_steps_gin_idx',
          'ciem_access_overly_repo_idx',
          'data_classifications_exposed_idx',
          'events_intel_truncated_pending_idx',
          'intel_matches_open_finding_idx',
          'security_searches_finished_prune_idx',
        ]);
      });
    }));

  it('guards enrich_event_addresses, permits bound->bound late anomalies once, and prunes old security_searches', () =>
    withRuntimeTestDb(async (app, owner) => {
      // enrich_event_addresses pins search_path=pg_catalog and does zero work on null or <= 0.
      await owner`insert into address_sources(source,last_run_at,last_outcome,last_ok_at)
        values('iptoasn',now(),'ok',now())`;
      await owner`insert into address_ranges(first_ip,last_ip,country,asn,asn_name)
        values('192.0.2.0','192.0.2.255','US',64512,'Example')`;
      await owner`insert into events(ingest_key,source,actor_kind,at,action,outcome,ip)
        values('enrich-guard-1','app','user',now(),'sign_in','success','192.0.2.10')`;
      for (const badLimit of [null, 0, -5]) {
        expect(await app`select * from enrich_event_addresses(${badLimit})`).toEqual([
          { enriched: 0, not_enrichable: 0 },
        ]);
      }
      expect(await app`select intel_at from events where ingest_key = 'enrich-guard-1'`).toEqual([
        { intel_at: null },
      ]);
      expect(await app`select * from enrich_event_addresses(5)`).toEqual([
        { enriched: 1, not_enrichable: 0 },
      ]);
      const [enrichFn] = await owner<{ prosecdef: boolean; proconfig: string[] | null }[]>`
        select prosecdef, proconfig from pg_catalog.pg_proc
        where pronamespace = 'public'::regnamespace and proname = 'enrich_event_addresses'`;
      expect(enrichFn).toEqual({ prosecdef: true, proconfig: ['search_path=pg_catalog'] });

      // guard_model_call permits bound -> bound anomaly recording when old.error_class is null
      // without lowering cost or mutating bound fields, and refuses a second write.
      const [boundNull] = await app<{ id: string }[]>`
        insert into model_calls
          (profile,purpose,router,requested_models,state,reserved_micros,actor_kind,reserved_at)
        values ('triage','job:bound-null','auto',array['vendor/model'],'reserved',500,'system',now())
        returning id`;
      await app`
        update model_calls set state='settled',cost_micros=500,cost_source='bound',
          error_class=null,finished_at=now()
        where id=${boundNull!.id}`;
      await expect(
        app`update model_calls set cost_micros=499,cost_source='bound',error_class='unexpected_model'
            where id=${boundNull!.id}`
      ).rejects.toMatchObject({ message: 'a model call records its outcome once' });
      await expect(
        app`update model_calls set cost_micros=500,cost_source='bound',error_class='timeout'
            where id=${boundNull!.id}`
      ).rejects.toMatchObject({ message: 'a model call records its outcome once' });
      await expect(
        owner`update model_calls set cost_micros=500,cost_source='bound',
              error_class='unexpected_model',reserved_micros=1 where id=${boundNull!.id}`
      ).rejects.toMatchObject({ message: 'a model call records its outcome once' });
      expect(
        await app`update model_calls set cost_micros=600,cost_source='bound',
            error_class='cost_over_bound',finished_at=clock_timestamp()
          where id=${boundNull!.id} returning id`
      ).toHaveLength(1);
      await expect(
        app`update model_calls set cost_micros=600,cost_source='bound',error_class='unexpected_model'
            where id=${boundNull!.id}`
      ).rejects.toMatchObject({ message: 'a model call records its outcome once' });

      // prune_security_searches_batch enforces the 30-day floor and keeps queued/recent searches.
      const [acct] = await owner<{ id: string }[]>`
        insert into accounts(role,email,display_name)
        values('member','search-prune@example.test','Prune User') returning id`;
      await app`
        insert into security_searches
          (account_id,question,state,mode,fallback_reason,plan,explanation,created_at,started_at,finished_at)
        values
          (${acct!.id},'old done 1','done','fallback','switched_off','{}','ok',
            now() - interval '45 days',now() - interval '45 days',now() - interval '45 days'),
          (${acct!.id},'old done 2','done','fallback','switched_off','{}','ok',
            now() - interval '40 days',now() - interval '40 days',now() - interval '40 days'),
          (${acct!.id},'recent done','done','fallback','switched_off','{}','ok',
            now() - interval '5 days',now() - interval '5 days',now() - interval '5 days')`;
      await app`
        insert into security_searches (account_id,question,state,created_at)
        values (${acct!.id},'queued old','queued',now() - interval '45 days')`;
      expect(
        await app`select prune_security_searches_batch(now() - interval '30 days', 1) as n`
      ).toEqual([{ n: 1 }]);
      expect(
        await app`select prune_security_searches_batch(now() - interval '30 days', 10) as n`
      ).toEqual([{ n: 1 }]);
      // Future cutoff cannot bypass the 30-day DB-clock minimum retention floor.
      expect(
        await app`select prune_security_searches_batch(now() + interval '90 days', 10) as n`
      ).toEqual([{ n: 0 }]);
      expect(await app`select question from security_searches order by question`).toEqual([
        { question: 'queued old' },
        { question: 'recent done' },
      ]);
    }));

  it('prunes finished scan_jobs as panoptes_app with a 30-day DB-clock floor and matching partial index', () =>
    withRuntimeTestDb(async (app, owner) => {
      const [idx] = await owner<{ indexdef: string }[]>`
        select indexdef from pg_catalog.pg_indexes
        where schemaname = 'public' and indexname = 'scan_jobs_finished_prune_idx'`;
      expect(idx?.indexdef).toContain("'done'");
      expect(idx?.indexdef).toContain("'failed'");

      await app`
        insert into scan_jobs (kind, payload, state, created_at, finished_at)
        values
          ('inventory.sync', '{"repo":"demo/app"}'::jsonb, 'done', now() - interval '45 days', now() - interval '45 days'),
          ('code.scan', '{"repo":"demo/app"}'::jsonb, 'failed', now() - interval '45 days', now() - interval '45 days'),
          ('inventory.sync', '{"repo":"demo/app"}'::jsonb, 'queued', now() - interval '45 days', null),
          ('inventory.sync', '{"repo":"demo/app"}'::jsonb, 'claimed', now() - interval '45 days', null),
          ('inventory.sync', '{"repo":"demo/app"}'::jsonb, 'done', now() - interval '10 days', now() - interval '10 days')`;
      await expect(app`delete from scan_jobs`).rejects.toMatchObject({ code: '42501' });

      const [first] = await app<{ n: number }[]>`
        select prune_scan_jobs_batch(now() - interval '30 days', 1) as n`;
      expect(first?.n).toBe(1);
      const [second] = await app<{ n: number }[]>`
        select prune_scan_jobs_batch(now() - interval '30 days', 10) as n`;
      expect(second?.n).toBe(1);

      // Passing a future cutoff cannot bypass the DB-clock 30-day minimum retention floor.
      const [futureAttempt] = await app<{ n: number }[]>`
        select prune_scan_jobs_batch(now() + interval '90 days', 10) as n`;
      expect(futureAttempt?.n).toBe(0);

      const remaining = await app<{ state: string }[]>`
        select state from scan_jobs order by state`;
      expect(remaining.map((r) => r.state)).toEqual(['claimed', 'done', 'queued']);
    }));

  it('upgrades 0065 to 0066 atomically with monitor view identifiers, alert subject_key, tables, indexes and empty default desktop feeds', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0066_round3_security_features.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0066_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);
        await owner`
          insert into activity_sources (source, label, configured, tls)
          values ('monitor-staging', 'staging', true, 'verify-full')`;
        await expect(
          owner`insert into activity_views (source, view) values ('monitor-staging', 'Bad-View!')`
        ).rejects.toMatchObject({ code: '23514' });

        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0067_rollback_test.sql');
        await writeFile(bad, 'select 1/0');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0067_rollback_test.sql');
        expect(
          await owner`
            select to_regclass('finding_suppressions') as supp,
                   to_regclass('deployed_commits') as dep,
                   to_regclass('desktop_release_feeds') as feeds,
                   to_regclass('desktop_release_checks') as checks,
                   to_regclass('finding_remediation_briefs') as briefs`
        ).toEqual([{ supp: null, dep: null, feeds: null, checks: null, briefs: null }]);
        expect(
          await owner`
            select column_name from information_schema.columns
            where table_schema = 'public' and table_name = 'alerts'
              and column_name = 'subject_key'`
        ).toEqual([]);

        await rm(bad);
        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        // Core security_monitor views and custom config-driven views are accepted by activity_views.
        for (const view of [
          'catalog_rls_status',
          'catalog_definer_functions',
          'webhook_receipts',
          'cron_jobs',
          'share_lookup_events',
          'custom_share_attempts',
        ]) {
          await owner`insert into activity_views (source, view) values ('monitor-staging', ${view})`;
        }
        await expect(
          owner`insert into activity_views (source, view) values ('monitor-staging', 'Invalid View')`
        ).rejects.toMatchObject({ code: '23514' });

        // desktop_release_feeds starts empty by default so no organisation-specific apps are hardcoded.
        expect(await owner`select app_key from desktop_release_feeds`).toEqual([]);

        // Round 3 indexes are installed.
        const indexes = await owner<{ indexname: string }[]>`
          select indexname from pg_catalog.pg_indexes
          where schemaname = 'public'
            and indexname in (
              'alerts_detection_subject_idx',
              'finding_suppressions_active_idx',
              'finding_suppressions_active_name_idx',
              'desktop_release_checks_feed_checked_idx',
              'finding_remediation_briefs_finding_idx'
            )
          order by indexname`;
        expect(indexes.map((r) => r.indexname)).toEqual([
          'alerts_detection_subject_idx',
          'desktop_release_checks_feed_checked_idx',
          'finding_remediation_briefs_finding_idx',
          'finding_suppressions_active_idx',
          'finding_suppressions_active_name_idx',
        ]);
      });
    }));

  it('enforces Round 3 constraints and append-only runtime privileges for panoptes_app', () =>
    withRuntimeTestDb(async (app, owner) => {
      const [acct] = await owner<{ id: string }[]>`
        insert into accounts (role, email, display_name)
        values ('admin', 'r3-contract@example.test', 'R3 Admin')
        returning id`;
      const [det] = await owner<{ id: string }[]>`
        insert into detections (key, title, severity, definition, created_by)
        values ('r3_target_det', 'Target alert test', 'high', '{"threshold":1}'::jsonb, 'system')
        returning id`;
      const [asset] = await app<{ id: string }[]>`
        insert into assets (kind, key, name) values ('repo', 'repo:acme/app', 'acme/app')
        returning id`;
      const [finding] = await app<{ id: string }[]>`
        insert into findings (asset_id, fingerprint, source, rule_id, severity, title)
        values (${asset!.id}, 'fp-r3-1', 'scanner', 'panoptes:r3', 'high', 'R3 finding')
        returning id`;

      // alerts.subject_key accepts bounded non-blank keys and rejects blank or oversized values.
      await app`
        insert into alerts (detection_id, severity, subject_key, event_count, first_event_at, last_event_at)
        values (${det!.id}, 'high', 'share_family:budget', 1, now(), now())`;
      for (const badSubject of ['   ', 'x'.repeat(301)]) {
        await expect(
          app`
            insert into alerts (detection_id, severity, subject_key, event_count, first_event_at, last_event_at)
            values (${det!.id}, 'high', ${badSubject}, 1, now(), now())`
        ).rejects.toMatchObject({ code: '23514' });
      }

      // finding_suppressions enforces action/target_severity coupling, active name uniqueness,
      // strict length/trim checks, column-scoped UPDATE, and prohibits DELETE.
      const [sup] = await app<{ id: string }[]>`
        insert into finding_suppressions
          (name, rule_pattern, action, target_severity, reason, expires_at, created_by)
        values (
          'Lower noise', 'gitleaks:generic-api-key', 'lower_severity', 'low',
          'Catalog hardware specs', now() + interval '30 days', ${acct!.id}
        )
        returning id`;
      // Duplicate active name (case- and whitespace-insensitive) rejected by partial unique index.
      await expect(
        app`
          insert into finding_suppressions
            (name, rule_pattern, action, reason, expires_at, created_by)
          values (
            '  lower noise  ', 'gitleaks:other', 'auto_false_positive',
            'Duplicate name', now() + interval '30 days', ${acct!.id}
          )`
      ).rejects.toMatchObject({ code: '23505' });
      // panoptes_app may update only soft-revoke and hit tracking columns, never immutable rule fields.
      await expect(
        app`update finding_suppressions set reason = 'tampered' where id = ${sup!.id}`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(
        app`update finding_suppressions set allow_critical = true where id = ${sup!.id}`
      ).rejects.toMatchObject({ code: '42501' });
      await app`
        update finding_suppressions
        set hit_count = hit_count + 1, last_hit_at = now(), revoked_at = now(), revoked_by = ${acct!.id}
        where id = ${sup!.id}`;
      // After revocation, the same name may be created again.
      await app`
        insert into finding_suppressions
          (name, rule_pattern, action, reason, expires_at, created_by)
        values (
          'Lower noise', 'gitleaks:generic-api-key', 'auto_false_positive',
          'Re-created after revoke', now() + interval '30 days', ${acct!.id}
        )`;
      for (const badSuppression of [
        app`
          insert into finding_suppressions (name, rule_pattern, action, target_severity, reason, expires_at)
          values ('Missing target', 'panoptes:*', 'lower_severity', null, 'Valid reason', now() + interval '1 day')`,
        app`
          insert into finding_suppressions (name, rule_pattern, action, target_severity, reason, expires_at)
          values ('Unexpected target', 'panoptes:*', 'suppress_at_scan', 'low', 'Valid reason', now() + interval '1 day')`,
        app`
          insert into finding_suppressions (name, rule_pattern, action, target_severity, reason, expires_at)
          values ('Too high', 'panoptes:*', 'lower_severity', 'high', 'Valid reason', now() + interval '1 day')`,
        app`
          insert into finding_suppressions (name, rule_pattern, action, reason, expires_at)
          values ('Short reason', 'panoptes:*', 'auto_false_positive', 'abc', now() + interval '1 day')`,
        app`
          insert into finding_suppressions (name, rule_pattern, action, reason, expires_at)
          values (${' '.repeat(120) + 'x'}, 'panoptes:*', 'auto_false_positive', 'Valid reason', now() + interval '1 day')`,
        app`
          insert into finding_suppressions (name, repo_name, rule_pattern, action, reason, expires_at)
          values ('Blank repo', '', 'panoptes:*', 'auto_false_positive', 'Valid reason', now() + interval '1 day')`,
        app`
          insert into finding_suppressions (name, source, rule_pattern, action, reason, expires_at)
          values ('Blank source', '   ', 'panoptes:*', 'auto_false_positive', 'Valid reason', now() + interval '1 day')`,
        app`
          insert into finding_suppressions (name, path_glob, rule_pattern, action, reason, expires_at)
          values ('Blank glob', '', 'panoptes:*', 'auto_false_positive', 'Valid reason', now() + interval '1 day')`,
      ]) {
        await expect(badSuppression).rejects.toMatchObject({ code: '23514' });
      }
      await expect(app`delete from finding_suppressions`).rejects.toMatchObject({ code: '42501' });

      // deployed_commits enforces environment, provider and commit SHA format, no DELETE.
      await app`
        insert into deployed_commits (repo_name, environment, commit_sha, provider, deployed_at)
        values ('acme/app', 'staging', ${'d'.repeat(40)}, 'netlify', now())`;
      await expect(
        app`
          insert into deployed_commits (repo_name, environment, commit_sha, provider, deployed_at)
          values ('acme/app', 'dev', ${'d'.repeat(40)}, 'netlify', now())`
      ).rejects.toMatchObject({ code: '23514' });
      await expect(
        app`
          insert into deployed_commits (repo_name, environment, commit_sha, provider, deployed_at)
          values ('acme/app', 'production', 'not-hex', 'github', now())`
      ).rejects.toMatchObject({ code: '23514' });
      await expect(
        app`
          insert into deployed_commits (repo_name, environment, commit_sha, provider, deployment_url, deployed_at)
          values ('acme/app', 'production', ${'d'.repeat(40)}, 'github', '   ', now())`
      ).rejects.toMatchObject({ code: '23514' });
      await expect(app`delete from deployed_commits`).rejects.toMatchObject({ code: '42501' });

      // desktop_release_feeds allows select/insert/update (no delete); checks are append-only.
      const [feed] = await app<{ id: string }[]>`
        insert into desktop_release_feeds (app_key, repo_name, tag_prefix, feed_base_url, manifest_files)
        values (
          'acme-studio', 'acme/app', 'acme-studio-v',
          'https://downloads.example.com/acme-studio/latest',
          array['latest-mac.yml', 'latest.yml']
        )
        returning id`;
      for (const badFeed of [
        app`
          insert into desktop_release_feeds (app_key, repo_name, tag_prefix, feed_base_url, manifest_files)
          values ('bad-scheme', 'acme/app', 'v', 'http://insecure.example', array['latest.yml'])`,
        app`
          insert into desktop_release_feeds (app_key, repo_name, tag_prefix, feed_base_url, manifest_files)
          values ('bare-https', 'acme/app', 'v', 'https://', array['latest.yml'])`,
        app`
          insert into desktop_release_feeds (app_key, repo_name, tag_prefix, feed_base_url, manifest_files)
          values ('long-url', 'acme/app', 'v', ${'https://downloads.example.com/' + 'a'.repeat(500)}, array['latest.yml'])`,
        app`
          insert into desktop_release_feeds (app_key, repo_name, tag_prefix, feed_base_url, manifest_files)
          values ('null-manifest', 'acme/app', 'v', 'https://downloads.example.com/app', array[null::text])`,
        app`
          insert into desktop_release_feeds (app_key, repo_name, tag_prefix, feed_base_url, manifest_files)
          values ('empty-manifest', 'acme/app', 'v', 'https://downloads.example.com/app', array[''])`,
      ]) {
        await expect(badFeed).rejects.toMatchObject({ code: '23514' });
      }
      await expect(app`delete from desktop_release_feeds`).rejects.toMatchObject({ code: '42501' });
      const [check] = await app<{ id: string }[]>`
        insert into desktop_release_checks (feed_id, status, live_version)
        values (${feed!.id}, 'ok', '2.0.0')
        returning id`;
      await expect(
        app`update desktop_release_checks set status = 'error' where id = ${check!.id}`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(app`delete from desktop_release_checks`).rejects.toMatchObject({
        code: '42501',
      });
      await expect(app`truncate desktop_release_checks`).rejects.toMatchObject({ code: '42501' });

      // finding_remediation_briefs is append-only for panoptes_app with unique (finding_id, evidence_hash).
      const hash = 'f'.repeat(64);
      await app`
        insert into finding_remediation_briefs (finding_id, evidence_hash, brief, created_by_kind, created_by_id)
        values (${finding!.id}, ${hash}, '{"root_cause":"test"}'::jsonb, 'account', ${acct!.id})`;
      await expect(
        app`
          insert into finding_remediation_briefs (finding_id, evidence_hash, brief, created_by_kind)
          values (${finding!.id}, ${hash}, '{"root_cause":"dup"}'::jsonb, 'system')`
      ).rejects.toMatchObject({ code: '23505' });
      await expect(
        app`
          insert into finding_remediation_briefs (finding_id, evidence_hash, brief, created_by_kind)
          values (${finding!.id}, 'short-hash', '{"root_cause":"bad"}'::jsonb, 'system')`
      ).rejects.toMatchObject({ code: '23514' });
      await expect(
        app`update finding_remediation_briefs set brief = '{}'::jsonb`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(app`delete from finding_remediation_briefs`).rejects.toMatchObject({
        code: '42501',
      });
      await expect(app`truncate finding_remediation_briefs`).rejects.toMatchObject({
        code: '42501',
      });
    }));

  it('upgrades 0066 to 0067 atomically with Wave 2 tables, seeded SLAs, multi-LLM columns and extended constraints', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0067_panoptes_enterprise_parity.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0067_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);
        expect(await owner`select to_regclass('cloud_accounts') as t`).toEqual([{ t: null }]);

        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0068_rollback_test.sql');
        await writeFile(bad, 'select 1/0');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0068_rollback_test.sql');
        expect(
          await owner`
            select to_regclass('cloud_accounts') as ca,
                   to_regclass('alert_sink_secrets') as ass,
                   to_regclass('pentest_engagements') as pe`
        ).toEqual([{ ca: null, ass: null, pe: null }]);

        await rm(bad);
        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        // Global compliance SLA defaults were seeded once for all 5 severities.
        const slaDefaults = await owner<{ severity: string; remediate_within_hours: number }[]>`
          select severity, remediate_within_hours
          from compliance_sla_rules
          where framework is null
          order by remediate_within_hours`;
        expect(slaDefaults).toEqual([
          { severity: 'critical', remediate_within_hours: 72 },
          { severity: 'high', remediate_within_hours: 336 },
          { severity: 'medium', remediate_within_hours: 720 },
          { severity: 'low', remediate_within_hours: 2160 },
          { severity: 'info', remediate_within_hours: 4320 },
        ]);

        // Multi-LLM defaults on model_settings and extended constraints on model_provider_secrets.
        expect(await owner`select active_provider, provider_status from model_settings`).toEqual([
          { active_provider: 'openrouter', provider_status: {} },
        ]);
        const iv = Buffer.alloc(12, 1);
        const ct = Buffer.alloc(32, 2);
        const tag = Buffer.alloc(16, 3);
        const fp = 'a'.repeat(64);
        await owner`
          insert into model_provider_secrets
            (provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint, endpoint_url, default_model)
          values
            ('ollama', 1, ${iv}, ${ct}, ${tag}, 'local-no-auth', ${fp}, 'http://127.0.0.1:11434', 'llama3.3:70b')`;
        await expect(
          owner`
            insert into model_provider_secrets
              (provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint, endpoint_url)
            values ('anthropic', 1, ${iv}, ${ct}, ${tag}, 'sk-ant-...1234', ${fp}, 'ftp://bad.example')`
        ).rejects.toMatchObject({ code: '23514' });
      });
    }));

  it('enforces Wave 2 least-privilege grants for panoptes_app and panoptes_scanner and keeps model_calls.provider immutable', () =>
    withScannerTestDb(async (scanner, owner) => {
      const [acct] = await owner<{ id: string }[]>`
        insert into accounts (role, email, display_name)
        values ('admin', 'wave2-grants@example.test', 'Wave 2 Admin')
        returning id`;
      if (!acct) throw new Error('Expected admin account');

      // panoptes_scanner has zero privileges on alert sinks, secrets, deliveries, exports, engagements,
      // threat models, and MITRE snapshots.
      for (const table of [
        'alert_sinks',
        'alert_sink_secrets',
        'alert_sink_deliveries',
        'compliance_evidence_exports',
        'pentest_engagements',
        'threat_model_snapshots',
        'mitre_coverage_snapshots',
      ]) {
        await expect(
          scanner`select * from ${scanner(table)} limit 1`,
          `scanner select ${table}`
        ).rejects.toMatchObject({ code: '42501' });
      }

      // Scanner can insert Wave 2 findings (including pqc/cloud_posture/pentest) and fire
      // report_finding_history trigger without error.
      const [asset] = await scanner<{ id: string }[]>`
        insert into assets (kind, key, name)
        values ('cloud_account', 'cloud:aws:123456789012', 'Acme AWS Prod')
        returning id`;
      if (!asset) throw new Error('Expected cloud asset');
      const [finding] = await scanner<{ id: string }[]>`
        insert into findings (asset_id, fingerprint, source, rule_id, severity, title)
        values (${asset.id}, 'fp-wave2-pqc-1', 'pqc', 'pqc:rsa-2048', 'medium', 'RSA-2048 key')
        returning id`;
      if (!finding) throw new Error('Expected finding');

      // Scanner can update cloud_accounts scan status columns only, never display_name/enabled,
      // and can write append-only posture_checks/sbom_snapshots/pqc_tls_probes but never UPDATE/DELETE them.
      const [cloudAcct] = await owner<{ id: string }[]>`
        insert into cloud_accounts (provider, account_key, display_name, created_by)
        values ('aws', 'aws:prod', 'Acme Cloud Prod', ${acct.id})
        returning id`;
      if (!cloudAcct) throw new Error('Expected cloud account');
      await scanner`
        update cloud_accounts set last_scanned_at = now(), last_status = 'ok', updated_at = now()
        where id = ${cloudAcct.id}`;
      await expect(
        scanner`update cloud_accounts set enabled = false where id = ${cloudAcct.id}`
      ).rejects.toMatchObject({ code: '42501' });
      const [check] = await scanner<{ id: string }[]>`
        insert into posture_checks (cloud_account_id, engine, check_id, title, severity, status, finding_id)
        values (${cloudAcct.id}, 'cspm', 'cspm:s3-public', 'Public bucket', 'high', 'fail', ${finding.id})
        returning id`;
      if (!check) throw new Error('Expected posture check');
      await expect(
        scanner`update posture_checks set status = 'pass' where id = ${check.id}`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(
        scanner`delete from posture_checks where id = ${check.id}`
      ).rejects.toMatchObject({ code: '42501' });

      // Scanner can update status/evidence columns on pentest_retests, never verification_mode.
      const [retest] = await owner<{ id: string }[]>`
        insert into pentest_retests (finding_id, verification_mode, requested_by)
        values (${finding.id}, 'static_scan', ${acct.id})
        returning id`;
      if (!retest) throw new Error('Expected pentest retest');
      await scanner`
        update pentest_retests
        set status = 'verified_fixed', evidence_summary = 'Clean rescan', completed_at = now()
        where id = ${retest.id}`;
      await expect(
        scanner`update pentest_retests set verification_mode = 'manual_attestation' where id = ${retest.id}`
      ).rejects.toMatchObject({ code: '42501' });

      // model_calls.provider is immutable for owner and runtime roles via guard_model_call.
      const [call] = await owner<{ id: string }[]>`
        insert into model_calls
          (provider, profile, purpose, router, requested_models, state, reserved_micros, actor_kind, reserved_at)
        values ('anthropic', 'triage', 'job:wave2', 'pinned', array['anthropic/claude-haiku-5.5'], 'reserved', 500, 'system', now())
        returning id`;
      if (!call) throw new Error('Expected model call');
      await owner`
        update model_calls
        set state = 'settled', cost_micros = 500, cost_source = 'bound', error_class = 'abandoned', finished_at = now()
        where id = ${call.id}`;
      await expect(
        owner`
          update model_calls
          set provider = 'openai', cost_micros = 100, cost_source = 'reported', error_class = null
          where id = ${call.id}`
      ).rejects.toMatchObject({ message: 'a model call records its outcome once' });
    }));

  it('upgrades 0067 to 0068 atomically with audit hardening indexes, cloudflare provider, and alert_sink_deliveries partial unique dedup', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0068_audit_hardening_and_indexes.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0068_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);
        // Before 0068, cloudflare is rejected in cloud_accounts.
        await expect(
          owner`
            insert into cloud_accounts (provider, account_key, display_name)
            values ('cloudflare', 'cf-prod', 'Cloudflare Prod')`
        ).rejects.toMatchObject({ code: '23514' });

        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0069_rollback_test.sql');
        await writeFile(bad, 'select 1/0');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0069_rollback_test.sql');
        await rm(bad);

        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        // Verify all 0068 indexes exist.
        const idxRows = await owner<{ indexname: string }[]>`
          select indexname from pg_indexes where schemaname = 'public'`;
        const idxNames = new Set(idxRows.map((r) => r.indexname));
        for (const expectedIdx of [
          'findings_engagement_id_idx',
          'ctem_risk_scores_composite_finding_idx',
          'pqc_tls_probes_host_port_probed_idx',
          'pqc_tls_probes_probed_idx',
          'posture_checks_checked_idx',
          'alert_sink_deliveries_delivered_idx',
          'sbom_snapshots_created_idx',
          'pqc_crypto_assets_observed_idx',
          'pqc_crypto_assets_finding_idx',
          'cloud_resources_last_seen_idx',
          'alert_sink_deliveries_sent_dedup_uidx',
          'alert_sink_deliveries_queued_dedup_uidx',
        ]) {
          expect(idxNames.has(expectedIdx), expectedIdx).toBe(true);
        }

        // Verify cloudflare is allowed in cloud_accounts and cloud_resources.
        const [cfAcct] = await owner<{ id: string }[]>`
          insert into cloud_accounts (provider, account_key, display_name)
          values ('cloudflare', 'cf-prod', 'Cloudflare Prod')
          returning id`;
        await owner`
          insert into cloud_resources
            (cloud_account_id, provider, resource_kind, resource_uid, name)
          values (${cfAcct!.id}, 'cloudflare', 'storage_bucket', 'r2:acme-bucket', 'acme-bucket')`;

        // Verify partial unique dedup allows queued -> sent transition and blocks duplicate sent or duplicate queued.
        const [sink] = await owner<{ id: string }[]>`
          insert into alert_sinks (kind, name, enabled)
          values ('slack', 'Dedup Slack', true)
          returning id`;
        await owner`
          insert into alert_sink_deliveries (sink_id, subject_kind, dedup_key, status)
          values (${sink!.id}, 'test', 'dedup:test:1', 'queued')`;
        await expect(
          owner`
            insert into alert_sink_deliveries (sink_id, subject_kind, dedup_key, status)
            values (${sink!.id}, 'test', 'dedup:test:1', 'queued')`
        ).rejects.toMatchObject({ code: '23505' });
        await owner`
          insert into alert_sink_deliveries (sink_id, subject_kind, dedup_key, status)
          values (${sink!.id}, 'test', 'dedup:test:1', 'sent')`;
        await expect(
          owner`
            insert into alert_sink_deliveries (sink_id, subject_kind, dedup_key, status)
            values (${sink!.id}, 'test', 'dedup:test:1', 'sent')`
        ).rejects.toMatchObject({ code: '23505' });
      });
    }));

  it('upgrades 0068 to 0069 atomically with local credential tables, constraints, and least-privilege grants', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0069_local_credentials.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0069_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);
        expect(
          await owner`
            select to_regclass('account_passwords') as pw,
                   to_regclass('account_passkeys') as pk,
                   to_regclass('webauthn_challenges') as ch`
        ).toEqual([{ pw: null, pk: null, ch: null }]);

        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0070_rollback_test.sql');
        await writeFile(bad, 'select 1/0');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0070_rollback_test.sql');
        expect(
          await owner`
            select to_regclass('account_passwords') as pw,
                   to_regclass('account_passkeys') as pk,
                   to_regclass('webauthn_challenges') as ch`
        ).toEqual([{ pw: null, pk: null, ch: null }]);
        await rm(bad);

        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        const [acct] = await owner<{ id: string }[]>`
          insert into accounts (role, email, display_name)
          values ('admin', 'local-auth@example.test', 'Local Auth Admin')
          returning id`;
        if (!acct) throw new Error('Expected account fixture');

        // Constraint checks on account_passwords, account_passkeys, and webauthn_challenges.
        const validHash = 'scrypt$32768$8$1$' + 'a'.repeat(22) + '$' + 'b'.repeat(86);
        const spki = Buffer.alloc(44, 7);
        await owner`
          insert into account_passwords (account_id, password_hash)
          values (${acct.id}, ${validHash})`;
        await owner`
          insert into account_passkeys (account_id, credential_id, public_key_spki, algorithm, label)
          values (${acct.id}, 'cred_id_sample_1234', ${spki}, -8, 'Work Security Key')`;
        await owner`
          insert into webauthn_challenges (challenge, kind, account_id, expires_at)
          values (${'c'.repeat(43)}, 'register', ${acct.id}, now() + interval '5 minutes')`;
        await owner`
          insert into webauthn_challenges (challenge, kind, account_id, expires_at)
          values (${'d'.repeat(43)}, 'authenticate', null, now() + interval '5 minutes')`;

        for (const badWrite of [
          owner`update account_passwords set password_hash = 'plaintext-not-scrypt'`,
          owner`
            insert into account_passkeys (account_id, credential_id, public_key_spki, algorithm, label)
            values (${acct.id}, 'bad_alg_cred', ${spki}, -999, 'Bad Alg')`,
          owner`
            insert into account_passkeys (account_id, credential_id, public_key_spki, algorithm, label)
            values (${acct.id}, 'blank_label_cred', ${spki}, -7, '   ')`,
          owner`
            insert into account_passkeys (account_id, credential_id, public_key_spki, algorithm, sign_count, label)
            values (${acct.id}, 'neg_count_cred', ${spki}, -7, -1, 'Neg Count')`,
          owner`
            insert into webauthn_challenges (challenge, kind, account_id, expires_at)
            values (${'e'.repeat(43)}, 'register', null, now() + interval '5 minutes')`,
          owner`
            insert into webauthn_challenges (challenge, kind, account_id, expires_at)
            values (${'f'.repeat(43)}, 'authenticate', ${acct.id}, now() + interval '5 minutes')`,
        ]) {
          await expect(badWrite).rejects.toMatchObject({ code: '23514' });
        }

        // Verify exact role privileges for panoptes_app and panoptes_scanner.
        expect(
          await owner`
            select
              has_table_privilege('panoptes_app', 'public.account_passwords', 'SELECT') as pw_sel,
              has_table_privilege('panoptes_app', 'public.account_passwords', 'UPDATE') as pw_upd,
              has_table_privilege('panoptes_app', 'public.account_passwords', 'DELETE') as pw_del,
              has_table_privilege('panoptes_app', 'public.account_passwords', 'TRUNCATE') as pw_trunc,
              has_table_privilege('panoptes_app', 'public.account_passkeys', 'UPDATE') as pk_upd,
              has_table_privilege('panoptes_app', 'public.account_passkeys', 'TRUNCATE') as pk_trunc,
              has_table_privilege('panoptes_app', 'public.webauthn_challenges', 'SELECT') as ch_sel,
              has_table_privilege('panoptes_app', 'public.webauthn_challenges', 'INSERT') as ch_ins,
              has_table_privilege('panoptes_app', 'public.webauthn_challenges', 'DELETE') as ch_del,
              has_table_privilege('panoptes_app', 'public.webauthn_challenges', 'UPDATE') as ch_upd,
              has_table_privilege('panoptes_app', 'public.webauthn_challenges', 'TRUNCATE') as ch_trunc,
              has_table_privilege('panoptes_scanner', 'public.account_passwords', 'SELECT') as sc_pw,
              has_table_privilege('panoptes_scanner', 'public.account_passkeys', 'SELECT') as sc_pk,
              has_table_privilege('panoptes_scanner', 'public.webauthn_challenges', 'SELECT') as sc_ch`
        ).toEqual([
          {
            pw_sel: true,
            pw_upd: true,
            pw_del: true,
            pw_trunc: false,
            pk_upd: true,
            pk_trunc: false,
            ch_sel: true,
            ch_ins: true,
            ch_del: true,
            ch_upd: false,
            ch_trunc: false,
            sc_pw: false,
            sc_pk: false,
            sc_ch: false,
          },
        ]);
      });
    }));

  it('upgrades 0069 to 0070 atomically with OIDC settings, encrypted client secret, cascade delete, and least-privilege grants', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0070_oidc_settings.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0070_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);
        expect(
          await owner`
            select to_regclass('oidc_settings') as settings,
                   to_regclass('oidc_client_secrets') as secrets`
        ).toEqual([{ settings: null, secrets: null }]);

        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0071_rollback_test.sql');
        await writeFile(bad, 'select 1/0');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0071_rollback_test.sql');
        expect(
          await owner`
            select to_regclass('oidc_settings') as settings,
                   to_regclass('oidc_client_secrets') as secrets`
        ).toEqual([{ settings: null, secrets: null }]);
        await rm(bad);

        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        const [acct] = await owner<{ id: string }[]>`
          insert into accounts (role, email, display_name)
          values ('admin', 'oidc-migration@example.test', 'OIDC Admin')
          returning id`;
        if (!acct) throw new Error('Expected admin account');

        const stateKey = 'a'.repeat(64);
        const validCiphertext = `v1.${'A'.repeat(16)}.${'B'.repeat(22)}.${'C'.repeat(24)}`;
        const validFp = 'b'.repeat(64);

        await owner`
          insert into oidc_settings
            (singleton, enabled, issuer, client_id, label, allowed_domains, state_cookie_key, updated_by_account_id)
          values
            (true, true, 'https://id.northwind.example', 'panoptes-web', 'Northwind SSO',
             array['northwind.example'], ${stateKey}, ${acct.id})`;
        await owner`
          insert into oidc_client_secrets
            (singleton, ciphertext, secret_masked, secret_fingerprint)
          values
            (true, ${validCiphertext}, 'oidc...0001', ${validFp})`;

        // Singleton constraint blocks a second row.
        await expect(
          owner`
            insert into oidc_settings (singleton, enabled, issuer, client_id, state_cookie_key)
            values (false, false, 'https://id.northwind.example', 'client', ${stateKey})`
        ).rejects.toMatchObject({ code: '23514' });

        // Check constraints reject http:// issuer, empty allowlists when enabled, bad state key, and bad secret envelope.
        for (const badWrite of [
          owner`update oidc_settings set issuer = 'http://id.northwind.example'`,
          owner`update oidc_settings set allowed_domains = '{}', allowed_emails = '{}', enabled = true`,
          owner`update oidc_settings set state_cookie_key = 'not-hex'`,
          owner`update oidc_settings set label = '<script>'`,
          owner`update oidc_client_secrets set ciphertext = 'plaintext-secret'`,
          owner`update oidc_client_secrets set secret_fingerprint = 'short'`,
        ]) {
          await expect(badWrite).rejects.toMatchObject({ code: '23514' });
        }

        // Deleting oidc_settings cascades to oidc_client_secrets.
        await owner`delete from oidc_settings where singleton = true`;
        expect(await owner`select 1 from oidc_client_secrets`).toHaveLength(0);

        // Least-privilege role grants for panoptes_app and panoptes_scanner.
        expect(
          await owner`
            select
              has_table_privilege('panoptes_app', 'public.oidc_settings', 'SELECT') as set_sel,
              has_table_privilege('panoptes_app', 'public.oidc_settings', 'INSERT') as set_ins,
              has_table_privilege('panoptes_app', 'public.oidc_settings', 'UPDATE') as set_upd,
              has_table_privilege('panoptes_app', 'public.oidc_settings', 'DELETE') as set_del,
              has_table_privilege('panoptes_app', 'public.oidc_settings', 'TRUNCATE') as set_trunc,
              has_table_privilege('panoptes_app', 'public.oidc_client_secrets', 'SELECT') as sec_sel,
              has_table_privilege('panoptes_app', 'public.oidc_client_secrets', 'INSERT') as sec_ins,
              has_table_privilege('panoptes_app', 'public.oidc_client_secrets', 'UPDATE') as sec_upd,
              has_table_privilege('panoptes_app', 'public.oidc_client_secrets', 'DELETE') as sec_del,
              has_table_privilege('panoptes_app', 'public.oidc_client_secrets', 'TRUNCATE') as sec_trunc,
              has_table_privilege('panoptes_scanner', 'public.oidc_settings', 'SELECT') as sc_set,
              has_table_privilege('panoptes_scanner', 'public.oidc_client_secrets', 'SELECT') as sc_sec`
        ).toEqual([
          {
            set_sel: true,
            set_ins: true,
            set_upd: true,
            set_del: true,
            set_trunc: false,
            sec_sel: true,
            sec_ins: true,
            sec_upd: true,
            sec_del: true,
            sec_trunc: false,
            sc_set: false,
            sc_sec: false,
          },
        ]);
      });
    }));

  it('upgrades to 0071_investigation_diagnostics atomically and enforces failure_category allowlist', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0071_investigation_diagnostics.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0071_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);

        const [caseRow] = await owner<{ id: string }[]>`
          insert into cases(title,severity,written_by_kind)
          values ('Northwind Ledger diagnostics upgrade','high','system') returning id`;
        const [item] = await owner<{ id: string }[]>`
          insert into analysis_items(kind,subject_id) values ('case',${caseRow!.id}) returning id`;
        await owner`insert into investigator_runs
          (item_id,case_id,runner_id,runner_kind,evidence_hash,started_at,finished_at,outcome,failure)
          values (${item!.id},${caseRow!.id},null,'model_provider','hash-pre-0071',now(),now(),'failed','invalid')`;

        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0072_rollback_test.sql');
        await writeFile(bad, 'select 1/0');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0072_rollback_test.sql');
        expect(
          await owner`select column_name from information_schema.columns
            where table_schema='public' and table_name='investigator_runs'
              and column_name='failure_category'`
        ).toHaveLength(0);
        await rm(bad);

        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        // Existing rows preserve null failure_category without altering history.
        expect(
          await owner`select failure,failure_category from investigator_runs where evidence_hash='hash-pre-0071'`
        ).toEqual([{ failure: 'invalid', failure_category: null }]);

        // Valid sanitized categories are accepted; raw text / unknown values fail check constraint.
        await owner`insert into investigator_runs
          (item_id,case_id,runner_id,runner_kind,evidence_hash,started_at,finished_at,outcome,failure,failure_category)
          values (${item!.id},${caseRow!.id},null,'model_provider','hash-post-0071',now(),now(),'failed','invalid','citation_out_of_range')`;

        await expect(
          owner`insert into investigator_runs
            (item_id,case_id,runner_id,runner_kind,evidence_hash,started_at,finished_at,outcome,failure,failure_category)
            values (${item!.id},${caseRow!.id},null,'model_provider','hash-bad',now(),now(),'failed','invalid','raw provider error text')`
        ).rejects.toMatchObject({ code: '23514' });
      });
    }));

  it('upgrades to 0072 atomically with scan_engine_runs constraints, cascades, and append-only grants', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0072_scan_engine_runs.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0072_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);
        expect(await owner`select to_regclass('scan_engine_runs') as tbl`).toEqual([{ tbl: null }]);

        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0073_rollback_test.sql');
        await writeFile(bad, 'select 1/0;');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0073_rollback_test.sql');
        expect(await owner`select to_regclass('scan_engine_runs') as tbl`).toEqual([{ tbl: null }]);
        await rm(bad);

        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        const [repo] = await owner<{ id: string }[]>`
          insert into repos (name, url, branches)
          values ('acme/api', 'https://github.com/acme/api.git', array['main'])
          returning id`;
        const [job] = await owner<{ id: string }[]>`
          insert into scan_jobs (kind, payload, state)
          values ('code.scan', '{"repo":"acme/api","branch":"main"}'::jsonb, 'done')
          returning id`;
        const started = new Date('2026-12-20T12:00:00.000Z');
        const finished = new Date('2026-12-20T12:00:05.000Z');

        const [run] = await owner<{ id: string }[]>`
          insert into scan_engine_runs
            (job_id, job_kind, repo_id, repo_name, branch, engine, outcome, findings_count,
             failure_reason, partial_coverage, started_at, finished_at)
          values
            (${job!.id}, 'code.scan', ${repo!.id}, 'acme/api', 'main', 'trivy', 'failed', 0,
             'trivy_db_unavailable', true, ${started}, ${finished})
          returning id`;
        expect(run?.id).toBeTruthy();

        // Check constraints reject unknown engines, bad outcomes, negative counts, overlong reasons, inverted timestamps.
        for (const badInsert of [
          owner`
            insert into scan_engine_runs (job_kind, engine, outcome, started_at, finished_at)
            values ('code.scan', 'unknown_engine', 'ok', ${started}, ${finished})`,
          owner`
            insert into scan_engine_runs (job_kind, engine, outcome, started_at, finished_at)
            values ('code.scan', 'trivy', 'unknown', ${started}, ${finished})`,
          owner`
            insert into scan_engine_runs (job_kind, engine, outcome, findings_count, started_at, finished_at)
            values ('code.scan', 'trivy', 'ok', -1, ${started}, ${finished})`,
          owner`
            insert into scan_engine_runs (job_kind, engine, outcome, failure_reason, started_at, finished_at)
            values ('code.scan', 'trivy', 'failed', ${'x'.repeat(241)}, ${started}, ${finished})`,
          owner`
            insert into scan_engine_runs (job_kind, engine, outcome, started_at, finished_at)
            values ('code.scan', 'trivy', 'ok', ${finished}, ${started})`,
        ]) {
          await expect(badInsert).rejects.toMatchObject({ code: '23514' });
        }

        // Removing the repo sets repo_id to null while preserving repo_name for triage.
        await owner`delete from repos where id = ${repo!.id}`;
        expect(
          await owner<{ repo_id: string | null; repo_name: string | null }[]>`
            select repo_id, repo_name from scan_engine_runs where id = ${run!.id}`
        ).toEqual([{ repo_id: null, repo_name: 'acme/api' }]);

        // Deleting the parent scan_jobs row cascades cleanly to scan_engine_runs.
        await owner`delete from scan_jobs where id = ${job!.id}`;
        expect(await owner`select 1 from scan_engine_runs where id = ${run!.id}`).toHaveLength(0);

        // Least-privilege append-only grants for panoptes_app and panoptes_scanner.
        expect(
          await owner`
            select
              has_table_privilege('panoptes_app', 'public.scan_engine_runs', 'SELECT') as app_sel,
              has_table_privilege('panoptes_app', 'public.scan_engine_runs', 'INSERT') as app_ins,
              has_table_privilege('panoptes_app', 'public.scan_engine_runs', 'UPDATE') as app_upd,
              has_table_privilege('panoptes_app', 'public.scan_engine_runs', 'DELETE') as app_del,
              has_table_privilege('panoptes_app', 'public.scan_engine_runs', 'TRUNCATE') as app_trunc,
              has_table_privilege('panoptes_scanner', 'public.scan_engine_runs', 'SELECT') as sc_sel,
              has_table_privilege('panoptes_scanner', 'public.scan_engine_runs', 'INSERT') as sc_ins,
              has_table_privilege('panoptes_scanner', 'public.scan_engine_runs', 'UPDATE') as sc_upd,
              has_table_privilege('panoptes_scanner', 'public.scan_engine_runs', 'DELETE') as sc_del,
              has_table_privilege('panoptes_scanner', 'public.scan_engine_runs', 'TRUNCATE') as sc_trunc`
        ).toEqual([
          {
            app_sel: true,
            app_ins: true,
            app_upd: false,
            app_del: false,
            app_trunc: false,
            sc_sel: true,
            sc_ins: true,
            sc_upd: false,
            sc_del: false,
            sc_trunc: false,
          },
        ]);
      });
    }));

  it('upgrades to 0073 atomically with retired resolution status, distinct transition history, and repo_retirement_runs grants', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0073_retired_resolution.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0073_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);
        expect(await owner`select to_regclass('repo_retirement_runs') as tbl`).toEqual([
          { tbl: null },
        ]);

        const [acct] = await owner<{ id: string }[]>`
          insert into accounts (role, email, display_name)
          values ('admin', 'retire-admin@example.test', 'Retire Admin')
          returning id`;
        const [asset] = await owner<{ id: string }[]>`
          insert into assets (kind, key, name)
          values ('repo', 'repo:acme/legacy', 'acme/legacy')
          returning id`;
        const [finding] = await owner<{ id: string }[]>`
          insert into findings (asset_id, fingerprint, source, rule_id, severity, title, first_seen_at, last_seen_at)
          values (${asset!.id}, ${'f'.repeat(64)}, 'scanner', 'opengrep:sample', 'critical', 'Legacy finding',
                  now() - interval '30 days', now() - interval '30 days')
          returning id`;

        // Pre-0073 rejects status = 'retired'.
        await expect(
          owner`update findings set status = 'retired' where id = ${finding!.id}`
        ).rejects.toMatchObject({ code: '23514' });

        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0074_rollback_test.sql');
        await writeFile(bad, 'select 1/0;');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0074_rollback_test.sql');
        expect(await owner`select to_regclass('repo_retirement_runs') as tbl`).toEqual([
          { tbl: null },
        ]);
        await rm(bad);

        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        // Transitioning to 'retired' records transition='retired' with suppressed_reason (never 'fixed')
        // and excludes the finding from active workflow_tickets.
        await owner`
          update findings
          set status = 'retired',
              resolved_at = now(),
              suppressed_reason = 'Repository decommissioned after service migration'
          where id = ${finding!.id}`;
        expect(
          await owner`
            select transition, reason
            from report_finding_history
            where finding_id = ${finding!.id}
            order by id`
        ).toEqual([
          { transition: 'opened', reason: null },
          { transition: 'retired', reason: 'Repository decommissioned after service migration' },
        ]);
        expect(
          await owner`
            select active, due_at
            from workflow_tickets
            where kind = 'finding' and id = ${finding!.id}`
        ).toEqual([{ active: false, due_at: null }]);

        // Reopening from 'retired' records 'reopened'.
        await owner`
          update findings
          set status = 'open', resolved_at = null, suppressed_reason = null
          where id = ${finding!.id}`;
        expect(
          await owner<{ transition: string }[]>`
            select transition
            from report_finding_history
            where finding_id = ${finding!.id}
            order by id`
        ).toEqual([
          { transition: 'opened' },
          { transition: 'retired' },
          { transition: 'reopened' },
        ]);

        // capture_finding_history pins search_path = pg_catalog.
        expect(
          await owner`
            select prosecdef, proconfig
            from pg_proc
            where pronamespace = 'public'::regnamespace and proname = 'capture_finding_history'`
        ).toEqual([{ prosecdef: true, proconfig: ['search_path=pg_catalog'] }]);

        // repo_retirement_runs enforces check constraints and per-repo idempotency uniqueness.
        const digest = 'a'.repeat(64);
        await owner`
          insert into repo_retirement_runs
            (repo_name, include_pulls, idempotency_key, scope_digest, reason,
             actor_account_id, retired_count, skipped_already_closed, retired_finding_ids)
          values
            ('acme/legacy', true, 'retire-key-001', ${digest}, 'Decommissioned after Q4 sunset',
             ${acct!.id}, 1, 2, array[${finding!.id}]::uuid[])`;
        await expect(
          owner`
            insert into repo_retirement_runs
              (repo_name, include_pulls, idempotency_key, scope_digest, reason,
               actor_account_id, retired_count, skipped_already_closed, retired_finding_ids)
            values
              ('acme/legacy', true, 'retire-key-001', ${digest}, 'Duplicate key same repo',
               ${acct!.id}, 1, 0, array[${finding!.id}]::uuid[])`
        ).rejects.toMatchObject({ code: '23505' });

        // Same idempotency_key is allowed on a different repository, and null idempotency_key repeats cleanly.
        await owner`
          insert into repo_retirement_runs
            (repo_name, include_pulls, idempotency_key, scope_digest, reason,
             actor_account_id, retired_count, skipped_already_closed, retired_finding_ids)
          values
            ('acme/other', true, 'retire-key-001', ${digest}, 'Different repo same key',
             ${acct!.id}, 0, 0, '{}'::uuid[]),
            ('acme/legacy', true, null, ${digest}, 'Run without idempotency key one',
             ${acct!.id}, 0, 0, '{}'::uuid[]),
            ('acme/legacy', true, null, ${digest}, 'Run without idempotency key two',
             ${acct!.id}, 0, 0, '{}'::uuid[])`;

        for (const badRun of [
          owner`
            insert into repo_retirement_runs
              (repo_name, scope_digest, reason, actor_account_id, retired_count, skipped_already_closed, retired_finding_ids)
            values ('../escape', ${digest}, 'Valid decommission reason', ${acct!.id}, 0, 0, '{}'::uuid[])`,
          owner`
            insert into repo_retirement_runs
              (repo_name, scope_digest, reason, actor_account_id, retired_count, skipped_already_closed, retired_finding_ids)
            values ('acme/legacy', 'not-sha256', 'Valid decommission reason', ${acct!.id}, 0, 0, '{}'::uuid[])`,
          owner`
            insert into repo_retirement_runs
              (repo_name, scope_digest, reason, actor_account_id, retired_count, skipped_already_closed, retired_finding_ids)
            values ('acme/legacy', ${digest}, 'short', ${acct!.id}, 0, 0, '{}'::uuid[])`,
          owner`
            insert into repo_retirement_runs
              (repo_name, idempotency_key, scope_digest, reason, actor_account_id, retired_count, skipped_already_closed, retired_finding_ids)
            values ('acme/legacy', 'short', ${digest}, 'Valid decommission reason', ${acct!.id}, 0, 0, '{}'::uuid[])`,
          owner`
            insert into repo_retirement_runs
              (repo_name, scope_digest, reason, actor_account_id, retired_count, skipped_already_closed, retired_finding_ids)
            values ('acme/legacy', ${digest}, 'Valid decommission reason', ${acct!.id}, 2, 0, '{}'::uuid[])`,
        ]) {
          await expect(badRun).rejects.toMatchObject({ code: '23514' });
        }

        // Least-privilege append-only grants: panoptes_app SELECT+INSERT only, panoptes_scanner none.
        expect(
          await owner`
            select
              has_table_privilege('panoptes_app', 'public.repo_retirement_runs', 'SELECT') as app_sel,
              has_table_privilege('panoptes_app', 'public.repo_retirement_runs', 'INSERT') as app_ins,
              has_table_privilege('panoptes_app', 'public.repo_retirement_runs', 'UPDATE') as app_upd,
              has_table_privilege('panoptes_app', 'public.repo_retirement_runs', 'DELETE') as app_del,
              has_table_privilege('panoptes_app', 'public.repo_retirement_runs', 'TRUNCATE') as app_trunc,
              has_table_privilege('panoptes_scanner', 'public.repo_retirement_runs', 'SELECT') as sc_sel,
              has_table_privilege('panoptes_scanner', 'public.repo_retirement_runs', 'INSERT') as sc_ins`
        ).toEqual([
          {
            app_sel: true,
            app_ins: true,
            app_upd: false,
            app_del: false,
            app_trunc: false,
            sc_sel: false,
            sc_ins: false,
          },
        ]);
      });
    }));

  it('upgrades to 0074 atomically with remediation verification columns, constraints, and reopen trigger', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0074_remediation_verification.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0074_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);
        expect(
          await owner`select column_name from information_schema.columns
            where table_schema = 'public' and table_name = 'findings'
              and column_name = 'reopened_at'`
        ).toHaveLength(0);

        const [asset] = await owner<{ id: string }[]>`
          insert into assets (kind, key, name)
          values ('repo', 'repo:acme/verify', 'acme/verify')
          returning id`;
        const [preFinding] = await owner<{ id: string }[]>`
          insert into findings (asset_id, fingerprint, source, rule_id, severity, title, status, resolved_at)
          values (${asset!.id}, 'fp-pre-0074', 'scanner', 'osv:CVE-2026-0001', 'high', 'Pre-existing fixed finding', 'fixed', now())
          returning id`;

        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0075_rollback_test.sql');
        await writeFile(bad, 'select 1/0;');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0075_rollback_test.sql');
        expect(
          await owner`select column_name from information_schema.columns
            where table_schema = 'public' and table_name = 'findings'
              and column_name = 'reopened_at'`
        ).toHaveLength(0);
        await rm(bad);

        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        // Existing rows get safe defaults without breaking history.
        const [afterUpgrade] = await owner<
          {
            reopened_at: Date | null;
            fresh_review_required: boolean;
            fresh_review_reason: string | null;
            verified_absent_at: Date | null;
            closure_evidence: Record<string, unknown> | null;
          }[]
        >`
          select reopened_at, fresh_review_required, fresh_review_reason, verified_absent_at, closure_evidence
          from findings where id = ${preFinding!.id}`;
        expect(afterUpgrade).toEqual({
          reopened_at: null,
          fresh_review_required: false,
          fresh_review_reason: null,
          verified_absent_at: null,
          closure_evidence: null,
        });

        // Constraints reject overlong/control-char fresh_review_reason and non-object closure_evidence.
        for (const badUpdate of [
          owner`update findings set fresh_review_reason = ${'x'.repeat(301)} where id = ${preFinding!.id}`,
          owner`update findings set fresh_review_reason = ${'bad\nline'} where id = ${preFinding!.id}`,
          owner`update findings set fresh_review_reason = '   ' where id = ${preFinding!.id}`,
          owner`update findings set closure_evidence = '[]'::jsonb where id = ${preFinding!.id}`,
        ]) {
          await expect(badUpdate).rejects.toMatchObject({ code: '23514' });
        }

        // Valid closure_evidence and verified_absent_at are accepted.
        const verifiedAt = new Date('2026-12-20T12:00:00.000Z');
        await owner`
          update findings
          set verified_absent_at = ${verifiedAt},
              closure_evidence = ${owner.json({ engine: 'osv', branches_verified: ['main'], commits: { main: 'a'.repeat(40) }, job_id: null, verified_at: verifiedAt.toISOString(), mode: 'auto_all_watched_branches' })}::jsonb
          where id = ${preFinding!.id}`;

        // Reopening a closed finding via UPDATE automatically records reopened_at and clears closure metadata.
        await owner`update findings set status = 'open', resolved_at = null where id = ${preFinding!.id}`;
        const [reopened] = await owner<
          {
            status: string;
            reopened_at: Date | null;
            verified_absent_at: Date | null;
            closure_evidence: Record<string, unknown> | null;
          }[]
        >`
          select status, reopened_at, verified_absent_at, closure_evidence
          from findings where id = ${preFinding!.id}`;
        expect(reopened?.status).toBe('open');
        expect(reopened?.reopened_at).toBeInstanceOf(Date);
        expect(reopened?.verified_absent_at).toBeNull();
        expect(reopened?.closure_evidence).toBeNull();
      });
    }));

  it('upgrades to 0075 atomically with service-scoped control metadata, control_drills, and append-only grants', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0075_soc2_scoping_and_drills.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0075_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);
        const [account] = await owner<{ id: string }[]>`
          insert into accounts(role,email,display_name)
          values ('admin','compliance@example.test','Compliance Lead') returning id`;
        const [service] = await owner<{ id: string }[]>`
          insert into services(name,owner_account_id,criticality,sensitivity,changed_by)
          values ('Billing API',${account!.id},'high','confidential',${account!.id}) returning id`;
        const preAt = new Date('2026-12-18T12:00:00.000Z');
        const preExp = new Date('2027-03-01T00:00:00.000Z');
        await owner`
          insert into control_changes
            (framework,control_id,revision,slot,action,actor_id,reference,summary,expires_at,at)
          values
            ('NIST CSF 2.0','ID.AM-02',1,1,'submit',${account!.id},'Pre-0075 Ref','Existing evidence',${preExp},${preAt})`;
        expect(await owner`select to_regclass('control_drills') as tbl`).toEqual([{ tbl: null }]);

        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0076_rollback_test.sql');
        await writeFile(bad, 'select 1/0;');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0076_rollback_test.sql');
        expect(await owner`select to_regclass('control_drills') as tbl`).toEqual([{ tbl: null }]);
        await rm(bad);

        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        // Existing control_changes rows preserve safe defaults without rewriting history.
        expect(
          await owner`
            select service_id, evidence_owner_account_id, evidence_kind, reviewed_at, drill_outcome, next_due_at
            from control_changes where control_id = 'ID.AM-02' and revision = 1`
        ).toEqual([
          {
            service_id: null,
            evidence_owner_account_id: null,
            evidence_kind: 'document',
            reviewed_at: null,
            drill_outcome: null,
            next_due_at: null,
          },
        ]);

        const drillAt = new Date('2026-12-20T12:00:00.000Z');
        const nextDue = new Date('2027-03-20T12:00:00.000Z');
        const [drill] = await owner<{ id: string }[]>`
          insert into control_drills
            (framework, control_id, service_id, drill_kind, title, owner_account_id, outcome,
             performed_at, reviewed_at, next_due_at, expires_at, evidence_ref, notes, recorded_by)
          values
            ('soc2', 'A1.2', ${service!.id}, 'backup_restore', 'Quarterly Billing restore drill',
             ${account!.id}, 'passed', ${drillAt}, ${drillAt}, ${nextDue}, ${nextDue},
             'DRILL-2026-Q4', 'Verified point-in-time restore under 15 minutes.', ${account!.id})
          returning id`;
        expect(drill?.id).toBeTruthy();

        // Check constraints reject invalid kinds, outcomes, inverted dates, and drill_outcome on non-drill evidence.
        for (const badInsert of [
          owner`
            insert into control_changes
              (framework,control_id,revision,slot,action,actor_id,reference,summary,expires_at,at,evidence_kind,drill_outcome)
            values
              ('NIST CSF 2.0','ID.AM-02',2,2,'submit',${account!.id},'Doc Ref','Not a drill',${preExp},${drillAt},'document','passed')`,
          owner`
            insert into control_drills
              (framework,control_id,drill_kind,title,outcome,performed_at,recorded_by)
            values
              ('unknown','A1.2','backup_restore','Bad framework','passed',${drillAt},${account!.id})`,
          owner`
            insert into control_drills
              (framework,control_id,drill_kind,title,outcome,performed_at,recorded_by)
            values
              ('soc2','A1.2','invalid_kind','Bad kind','passed',${drillAt},${account!.id})`,
          owner`
            insert into control_drills
              (framework,control_id,drill_kind,title,outcome,performed_at,next_due_at,recorded_by)
            values
              ('soc2','A1.2','backup_restore','Backwards due date','passed',${drillAt},${preAt},${account!.id})`,
        ]) {
          await expect(badInsert).rejects.toMatchObject({ code: '23514' });
        }

        // Least-privilege append-only grants for panoptes_app and zero grants for panoptes_scanner.
        expect(
          await owner`
            select
              has_table_privilege('panoptes_app', 'public.control_drills', 'SELECT') as app_sel,
              has_table_privilege('panoptes_app', 'public.control_drills', 'INSERT') as app_ins,
              has_table_privilege('panoptes_app', 'public.control_drills', 'UPDATE') as app_upd,
              has_table_privilege('panoptes_app', 'public.control_drills', 'DELETE') as app_del,
              has_table_privilege('panoptes_app', 'public.control_drills', 'TRUNCATE') as app_trunc,
              has_table_privilege('panoptes_scanner', 'public.control_drills', 'SELECT') as sc_sel,
              has_table_privilege('panoptes_scanner', 'public.control_drills', 'INSERT') as sc_ins`
        ).toEqual([
          {
            app_sel: true,
            app_ins: true,
            app_upd: false,
            app_del: false,
            app_trunc: false,
            sc_sel: false,
            sc_ins: false,
          },
        ]);
      });
    }));

  it('upgrades to 0076 atomically allowing llamacpp across model_provider_secrets, model_settings, and model_calls', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0076_llamacpp_provider.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0076_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);

        const iv = Buffer.alloc(12, 1);
        const ct = Buffer.alloc(32, 2);
        const tag = Buffer.alloc(16, 3);
        const fp = 'c'.repeat(64);

        // Before 0076, llamacpp is rejected on all three tables.
        await expect(
          owner`insert into model_provider_secrets
            (provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint, endpoint_url, default_model)
            values ('llamacpp', 1, ${iv}, ${ct}, ${tag}, 'local-no-auth', ${fp}, 'http://127.0.0.1:8080', 'llamacpp/default')`
        ).rejects.toMatchObject({ code: '23514' });
        await expect(
          owner`update model_settings set active_provider = 'llamacpp'`
        ).rejects.toMatchObject({ code: '23514' });
        await expect(
          owner`insert into model_calls
            (provider, profile, purpose, router, requested_models, state, reserved_micros, actor_kind, reserved_at)
            values ('llamacpp', 'triage', 'job:pre76', 'pinned', array['llamacpp/default'], 'reserved', 0, 'system', now())`
        ).rejects.toMatchObject({ code: '23514' });

        // Atomic rollback test.
        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0077_rollback_test.sql');
        await writeFile(bad, 'select 1/0');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0077_rollback_test.sql');
        await expect(
          owner`update model_settings set active_provider = 'llamacpp'`
        ).rejects.toMatchObject({ code: '23514' });

        await rm(bad);
        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        // After 0076, llamacpp is accepted across all three tables while unknown providers stay rejected.
        await owner`insert into model_provider_secrets
          (provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint, endpoint_url, default_model)
          values ('llamacpp', 1, ${iv}, ${ct}, ${tag}, 'local-no-auth', ${fp}, 'http://127.0.0.1:8080', 'llamacpp/default')`;
        await owner`update model_settings set active_provider = 'llamacpp'`;
        await owner`insert into model_calls
          (provider, profile, purpose, router, requested_models, state, reserved_micros, actor_kind, reserved_at)
          values ('llamacpp', 'triage', 'job:post76', 'pinned', array['llamacpp/default'], 'reserved', 0, 'system', now())`;
        await expect(
          owner`update model_settings set active_provider = 'unknown_provider'`
        ).rejects.toMatchObject({ code: '23514' });
      });
    }));

  it('upgrades to 0077_oidc_trust_modes atomically with trust_mode, allowed_groups, and updated trust policy constraints', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0077_oidc_trust_modes.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0077_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);

        const stateKey = 'd'.repeat(64);
        await owner`
          insert into oidc_settings
            (singleton, enabled, issuer, client_id, label, allowed_domains, state_cookie_key)
          values
            (true, true, 'https://id.northwind.example', 'panoptes-web', 'Northwind SSO',
             array['northwind.example'], ${stateKey})`;

        expect(
          await owner`
            select column_name from information_schema.columns
            where table_schema = 'public' and table_name = 'oidc_settings'
              and column_name in ('trust_mode', 'allowed_groups')`
        ).toHaveLength(0);

        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0078_rollback_test.sql');
        await writeFile(bad, 'select 1/0;');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0078_rollback_test.sql');
        expect(
          await owner`
            select column_name from information_schema.columns
            where table_schema = 'public' and table_name = 'oidc_settings'
              and column_name in ('trust_mode', 'allowed_groups')`
        ).toHaveLength(0);
        await rm(bad);

        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        // Existing pre-0077 row preserves fail-closed allowlist defaults.
        expect(
          await owner`
            select trust_mode, allowed_groups
            from oidc_settings where singleton = true`
        ).toEqual([{ trust_mode: 'allowlist', allowed_groups: [] }]);

        // Valid updates across existing_accounts, idp_groups (allowed_groups or admin_groups), and issuer.
        await owner`
          update oidc_settings
          set trust_mode = 'existing_accounts',
              allowed_domains = '{}',
              allowed_emails = '{}',
              allowed_groups = '{}',
              admin_groups = '{}',
              enabled = true`;
        await owner`
          update oidc_settings
          set trust_mode = 'idp_groups',
              allowed_groups = array['panoptes-users'],
              admin_groups = '{}',
              enabled = true`;
        await owner`
          update oidc_settings
          set trust_mode = 'idp_groups',
              allowed_groups = '{}',
              admin_groups = array['panoptes-admins'],
              enabled = true`;
        await owner`
          update oidc_settings
          set trust_mode = 'issuer',
              allowed_domains = '{}',
              allowed_emails = '{}',
              allowed_groups = '{}',
              admin_groups = '{}',
              enabled = true`;

        // Check constraints reject invalid trust_mode, empty/null allowed_groups entries, and
        // fail-closed allowlist/idp_groups misconfigurations when enabled.
        for (const badWrite of [
          owner`update oidc_settings set trust_mode = 'wildcard'`,
          owner`update oidc_settings set allowed_groups = array['']`,
          owner`update oidc_settings set allowed_groups = array[null::text]`,
          owner`update oidc_settings set trust_mode = 'allowlist', allowed_domains = '{}', allowed_emails = '{}', enabled = true`,
          owner`update oidc_settings set trust_mode = 'idp_groups', allowed_groups = '{}', admin_groups = '{}', enabled = true`,
        ]) {
          await expect(badWrite).rejects.toMatchObject({ code: '23514' });
        }

        // Disabled rows may still clear lists before choosing a trust mode.
        await owner`
          update oidc_settings
          set enabled = false,
              trust_mode = 'allowlist',
              allowed_domains = '{}',
              allowed_emails = '{}',
              allowed_groups = '{}',
              admin_groups = '{}'`;

        // Role grants on oidc_settings remain intact.
        expect(
          await owner`
            select
              has_table_privilege('panoptes_app', 'public.oidc_settings', 'SELECT') as set_sel,
              has_table_privilege('panoptes_app', 'public.oidc_settings', 'UPDATE') as set_upd,
              has_table_privilege('panoptes_app', 'public.oidc_settings', 'TRUNCATE') as set_trunc,
              has_table_privilege('panoptes_scanner', 'public.oidc_settings', 'SELECT') as sc_set`
        ).toEqual([{ set_sel: true, set_upd: true, set_trunc: false, sc_set: false }]);
      });
    }));

  it('upgrades to 0078_formal_risk_exceptions atomically with critical bounds, revocation checks, lineage, and least-privilege grants', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0078_formal_risk_exceptions.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0078_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);

        const [admin] = await owner<{ id: string }[]>`
          insert into accounts(role, email, display_name)
          values ('admin', 'risk-admin@example.test', 'Risk Admin') returning id`;
        const [asset] = await owner<{ id: string }[]>`
          insert into assets(kind, key, name)
          values ('repo', 'repo:acme/risk-exc', 'acme/risk-exc') returning id`;
        const [highFinding] = await owner<{ id: string }[]>`
          insert into findings(asset_id, fingerprint, source, rule_id, severity, title)
          values (${asset!.id}, 'fp-high-0078', 'scanner', 'rule.high', 'high', 'High finding')
          returning id`;
        const [critFinding] = await owner<{ id: string }[]>`
          insert into findings(asset_id, fingerprint, source, rule_id, severity, title)
          values (${asset!.id}, 'fp-crit-0078', 'scanner', 'rule.crit', 'critical', 'Critical finding')
          returning id`;
        const [rule] = await owner<{ id: string }[]>`
          insert into workflow_rules(name, kind, filters, actions)
          values ('Auto rule', 'finding', '{"repo":"acme/risk-exc"}'::jsonb, '{"label":"watch"}'::jsonb)
          returning id`;

        const preAt = new Date('2026-12-10T00:00:00.000Z');
        const [preException] = await owner<{ id: string }[]>`
          insert into workflow_exceptions
            (finding_id, initial_status, severity, reason, days, requested_at, requested_by_account_id)
          values
            (${highFinding!.id}, 'open', 'high', 'Pre-0078 pending exception', 30, ${preAt}, ${admin!.id})
          returning id`;

        // Pre-0078 rejects critical severity and revoked state.
        await expect(
          owner`
            insert into workflow_exceptions
              (finding_id, initial_status, severity, reason, days, requested_at, requested_by_account_id)
            values
              (${critFinding!.id}, 'open', 'critical', 'Critical pre-0078', 14, ${preAt}, ${admin!.id})`
        ).rejects.toMatchObject({ code: '23514' });

        // Atomic rollback test.
        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0079_rollback_test.sql');
        await writeFile(bad, 'select 1/0;');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0079_rollback_test.sql');
        expect(
          await owner`
            select column_name from information_schema.columns
            where table_schema = 'public' and table_name = 'workflow_exceptions'
              and column_name in ('compensating_controls', 'risk_owner_account_id', 'revoked_by_account_id', 'revoked_at', 'revocation_note', 'renewed_from_id')`
        ).toHaveLength(0);
        await rm(bad);

        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        // Existing pre-0078 row preserves safe null defaults.
        expect(
          await owner`
            select compensating_controls, risk_owner_account_id, revoked_by_account_id,
                   revoked_at, revocation_note, renewed_from_id
            from workflow_exceptions where id = ${preException!.id}`
        ).toEqual([
          {
            compensating_controls: null,
            risk_owner_account_id: null,
            revoked_by_account_id: null,
            revoked_at: null,
            revocation_note: null,
            renewed_from_id: null,
          },
        ]);

        // DB CHECK constraints strictly reject:
        // 1. rule-created critical exceptions
        // 2. critical exceptions > 30 days
        // 3. critical exceptions without compensating controls (null or blank)
        // 4. revoked exceptions missing revoked_by_account_id / revoked_at / revocation_note
        // 5. self-referential renewed_from_id
        for (const badWrite of [
          owner`
            insert into workflow_exceptions
              (finding_id, initial_status, severity, reason, days, requested_at, rule_id, compensating_controls)
            values
              (${critFinding!.id}, 'open', 'critical', 'Rule critical', 14, ${preAt}, ${rule!.id}, 'WAF rule')`,
          owner`
            insert into workflow_exceptions
              (finding_id, initial_status, severity, reason, days, requested_at, requested_by_account_id, compensating_controls)
            values
              (${critFinding!.id}, 'open', 'critical', 'Too long critical', 31, ${preAt}, ${admin!.id}, 'WAF rule')`,
          owner`
            insert into workflow_exceptions
              (finding_id, initial_status, severity, reason, days, requested_at, requested_by_account_id, compensating_controls)
            values
              (${critFinding!.id}, 'open', 'critical', 'Missing controls', 14, ${preAt}, ${admin!.id}, null)`,
          owner`
            insert into workflow_exceptions
              (finding_id, initial_status, severity, reason, days, requested_at, requested_by_account_id, compensating_controls)
            values
              (${critFinding!.id}, 'open', 'critical', 'Blank controls', 14, ${preAt}, ${admin!.id}, '   ')`,
          owner`
            update workflow_exceptions
            set state = 'revoked', revoked_by_account_id = ${admin!.id}, revoked_at = ${preAt}, revocation_note = null
            where id = ${preException!.id}`,
          owner`
            update workflow_exceptions
            set renewed_from_id = id
            where id = ${preException!.id}`,
        ]) {
          await expect(badWrite).rejects.toMatchObject({ code: '23514' });
        }

        // Valid critical exception (human requester, <= 30d, compensating controls) and revocation succeed.
        const [critExc] = await owner<{ id: string }[]>`
          insert into workflow_exceptions
            (finding_id, state, initial_status, severity, reason, days, requested_at,
             requested_by_account_id, reviewed_by_account_id, decided_at, review_note,
             expires_at, compensating_controls, risk_owner_account_id)
          values
            (${critFinding!.id}, 'approved', 'open', 'critical', 'Freeze window', 30, ${preAt},
             ${admin!.id}, ${admin!.id}, ${preAt}, 'Approved with WAF',
             ${new Date(preAt.getTime() + 30 * 86_400_000)}, 'WAF virtual patch enforced', ${admin!.id})
          returning id`;
        expect(critExc?.id).toBeTruthy();

        await owner`
          update workflow_exceptions
          set state = 'revoked',
              revoked_by_account_id = ${admin!.id},
              revoked_at = ${new Date(preAt.getTime() + 86_400_000)},
              revocation_note = 'Patch deployed early'
          where id = ${critExc!.id}`;

        // Least-privilege grants preserved for panoptes_app and panoptes_scanner.
        expect(
          await owner`
            select
              has_table_privilege('panoptes_app', 'public.workflow_exceptions', 'SELECT') as app_sel,
              has_table_privilege('panoptes_app', 'public.workflow_exceptions', 'INSERT') as app_ins,
              has_table_privilege('panoptes_app', 'public.workflow_exceptions', 'UPDATE') as app_upd,
              has_table_privilege('panoptes_app', 'public.workflow_exceptions', 'DELETE') as app_del,
              has_table_privilege('panoptes_app', 'public.workflow_exceptions', 'TRUNCATE') as app_trunc,
              has_table_privilege('panoptes_scanner', 'public.workflow_exceptions', 'SELECT') as sc_sel,
              has_table_privilege('panoptes_scanner', 'public.workflow_exceptions', 'INSERT') as sc_ins,
              has_table_privilege('panoptes_scanner', 'public.workflow_exceptions', 'UPDATE') as sc_upd,
              has_table_privilege('panoptes_scanner', 'public.workflow_exceptions', 'DELETE') as sc_del,
              has_table_privilege('panoptes_scanner', 'public.workflow_exceptions', 'TRUNCATE') as sc_trunc`
        ).toEqual([
          {
            app_sel: true,
            app_ins: true,
            app_upd: true,
            app_del: false,
            app_trunc: false,
            sc_sel: true,
            sc_ins: false,
            sc_upd: true,
            sc_del: false,
            sc_trunc: false,
          },
        ]);
      });
    }));

  it('upgrades to 0079_vex_statements atomically with active dedupe index, check constraints, and least-privilege grants', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0079_vex_statements.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0079_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);

        const [account] = await owner<{ id: string }[]>`
          insert into accounts (role, email, display_name)
          values ('admin', 'vex-admin@example.test', 'VEX Admin')
          returning id`;
        expect(await owner`select to_regclass('vex_statements') as tbl`).toEqual([{ tbl: null }]);

        // Atomic rollback test: a broken migration after 0079 rolls back 0079 too.
        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0080_rollback_test.sql');
        await writeFile(bad, 'select 1/0;');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0080_rollback_test.sql');
        expect(await owner`select to_regclass('vex_statements') as tbl`).toEqual([{ tbl: null }]);
        await rm(bad);

        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        const issuedAt = new Date('2026-12-20T10:00:00.000Z');
        const [inserted] = await owner<{ id: string }[]>`
          insert into vex_statements
            (format, document_id, author, issued_at, vuln_id, product_id, status, justification, impact_statement, imported_by_account_id)
          values
            ('openvex', 'https://northwind.example/vex/1', 'Northwind Security', ${issuedAt},
             'CVE-2026-1001', 'pkg:npm/lodash@4.17.20', 'not_affected',
             'vulnerable_code_not_in_execute_path', 'Not reachable in production bundle.', ${account!.id})
          returning id`;
        expect(inserted?.id).toBeTruthy();

        // Active deduplication index rejects duplicate active (format, document_id, vuln_id, product_id).
        await expect(
          owner`
            insert into vex_statements
              (format, document_id, author, issued_at, vuln_id, product_id, status, justification)
            values
              ('openvex', 'https://northwind.example/vex/1', 'Northwind Security', ${issuedAt},
               'CVE-2026-1001', 'pkg:npm/lodash@4.17.20', 'not_affected', 'component_not_present')`
        ).rejects.toMatchObject({ code: '23505' });

        // Revoking allows a fresh replacement statement for the same tuple while preserving the revoked row.
        await owner`
          update vex_statements
          set revoked_at = now(),
              revoked_by_account_id = ${account!.id},
              revocation_reason = 'Superseded by updated vendor statement'
          where id = ${inserted!.id}`;
        await owner`
          insert into vex_statements
            (format, document_id, author, issued_at, vuln_id, product_id, status, action_statement)
          values
            ('openvex', 'https://northwind.example/vex/1', 'Northwind Security', ${issuedAt},
             'CVE-2026-1001', 'pkg:npm/lodash@4.17.20', 'affected', 'Upgrade to 4.17.21')`;

        // Check constraints reject invalid format, status, justification, not_affected without justification/impact,
        // and inconsistent revocation fields.
        for (const badWrite of [
          owner`
            insert into vex_statements
              (format, document_id, author, issued_at, vuln_id, product_id, status)
            values
              ('csaf', 'doc-1', 'Vendor', ${issuedAt}, 'CVE-2026-2001', 'pkg:npm/a@1.0.0', 'affected')`,
          owner`
            insert into vex_statements
              (format, document_id, author, issued_at, vuln_id, product_id, status)
            values
              ('openvex', 'doc-2', 'Vendor', ${issuedAt}, 'CVE-2026-2002', 'pkg:npm/a@1.0.0', 'dismissed')`,
          owner`
            insert into vex_statements
              (format, document_id, author, issued_at, vuln_id, product_id, status, justification)
            values
              ('openvex', 'doc-3', 'Vendor', ${issuedAt}, 'CVE-2026-2003', 'pkg:npm/a@1.0.0', 'not_affected', 'bogus_justification')`,
          owner`
            insert into vex_statements
              (format, document_id, author, issued_at, vuln_id, product_id, status)
            values
              ('openvex', 'doc-4', 'Vendor', ${issuedAt}, 'CVE-2026-2004', 'pkg:npm/a@1.0.0', 'not_affected')`,
          owner`
            insert into vex_statements
              (format, document_id, author, issued_at, vuln_id, product_id, status, revoked_at)
            values
              ('openvex', 'doc-5', 'Vendor', ${issuedAt}, 'CVE-2026-2005', 'pkg:npm/a@1.0.0', 'fixed', now())`,
          owner`
            insert into vex_statements
              (format, document_id, author, issued_at, vuln_id, product_id, status, revocation_reason)
            values
              ('openvex', 'doc-6', 'Vendor', ${issuedAt}, 'CVE-2026-2006', 'pkg:npm/a@1.0.0', 'fixed', 'Reason without revoked_at')`,
        ]) {
          await expect(badWrite).rejects.toMatchObject({ code: '23514' });
        }

        // Least-privilege role grants: panoptes_app has SELECT, INSERT, UPDATE only (NO DELETE/TRUNCATE);
        // panoptes_scanner has zero privileges.
        expect(
          await owner`
            select
              has_table_privilege('panoptes_app', 'public.vex_statements', 'SELECT') as app_sel,
              has_table_privilege('panoptes_app', 'public.vex_statements', 'INSERT') as app_ins,
              has_table_privilege('panoptes_app', 'public.vex_statements', 'UPDATE') as app_upd,
              has_table_privilege('panoptes_app', 'public.vex_statements', 'DELETE') as app_del,
              has_table_privilege('panoptes_app', 'public.vex_statements', 'TRUNCATE') as app_trunc,
              has_table_privilege('panoptes_scanner', 'public.vex_statements', 'SELECT') as sc_sel,
              has_table_privilege('panoptes_scanner', 'public.vex_statements', 'INSERT') as sc_ins,
              has_table_privilege('panoptes_scanner', 'public.vex_statements', 'UPDATE') as sc_upd`
        ).toEqual([
          {
            app_sel: true,
            app_ins: true,
            app_upd: true,
            app_del: false,
            app_trunc: false,
            sc_sel: false,
            sc_ins: false,
            sc_upd: false,
          },
        ]);
      });
    }));

  it('upgrades to 0080_ci_audit_policies atomically with defaults, constraints, indexes, and least-privilege grants', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0080_ci_audit_policies.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0080_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);

        const [admin] = await owner<{ id: string }[]>`
          insert into accounts (role, email, display_name)
          values ('admin', 'ci-policy-admin@example.test', 'CI Policy Admin')
          returning id`;
        const [preRun] = await owner<{ id: string }[]>`
          insert into deep_audit_runs (
            repo, branch, mode, budget_micros, state, skill_commit, skill_version
          )
          values (
            'acme/app', 'staging', 'unit', 1000000, 'done',
            ${DEEP_AUDIT_SKILL_COMMIT}, ${DEEP_AUDIT_SKILL_VERSION}
          )
          returning id`;
        expect(await owner`select to_regclass('ci_gate_policies') as tbl`).toEqual([{ tbl: null }]);

        // Atomic rollback test: a broken migration after 0080 rolls back 0080 completely.
        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0081_rollback_test.sql');
        await writeFile(bad, 'select 1/0;');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0081_rollback_test.sql');
        expect(await owner`select to_regclass('ci_gate_policies') as tbl`).toEqual([{ tbl: null }]);
        expect(
          await owner`
            select column_name from information_schema.columns
            where table_schema = 'public' and table_name = 'deep_audit_runs'
              and column_name in ('diff_hash', 'trigger_source', 'ci_context')`
        ).toHaveLength(0);
        await rm(bad);

        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        // Existing pre-0080 deep_audit_runs row keeps safe defaults.
        expect(
          await owner`
            select diff_hash, trigger_source, ci_context
            from deep_audit_runs
            where id = ${preRun!.id}`
        ).toEqual([{ diff_hash: null, trigger_source: 'manual', ci_context: {} }]);

        // Desk-wide default policy row '*' is seeded with safe defaults.
        const [defaultRow] = await owner`
          select repo, enabled, fail_on, llm_audit_mode, llm_audit_trigger_label,
                 llm_audit_per_pr_budget_micros, llm_audit_monthly_budget_micros,
                 llm_audit_block_on, llm_audit_allow_forks
          from ci_gate_policies
          where repo = '*'`;
        expect(defaultRow).toEqual({
          repo: '*',
          enabled: true,
          fail_on: 'high',
          llm_audit_mode: 'off',
          llm_audit_trigger_label: 'panoptes-audit',
          llm_audit_per_pr_budget_micros: 500_000,
          llm_audit_monthly_budget_micros: 15_000_000,
          llm_audit_block_on: 'advisory',
          llm_audit_allow_forks: false,
        });

        // Valid per-repo policy insert succeeds; duplicate repo is rejected.
        await owner`
          insert into ci_gate_policies (repo, llm_audit_mode, updated_by_account_id)
          values ('acme/app', 'risk_triggered', ${admin!.id})`;
        await expect(
          owner`insert into ci_gate_policies (repo) values ('acme/app')`
        ).rejects.toMatchObject({ code: '23505' });

        // Check constraints reject invalid repo names, non-array jsonb, out-of-range budgets,
        // blank labels, invalid enums, invalid diff_hash, and non-object ci_context.
        for (const badWrite of [
          owner`insert into ci_gate_policies (repo) values ('../escape')`,
          owner`insert into ci_gate_policies (repo) values ('bad repo with spaces')`,
          owner`insert into ci_gate_policies (repo, engines) values ('acme/e1', '{}'::jsonb)`,
          owner`insert into ci_gate_policies (repo, fail_on) values ('acme/e2', 'info')`,
          owner`insert into ci_gate_policies (repo, llm_audit_mode) values ('acme/e3', 'always')`,
          owner`insert into ci_gate_policies (repo, llm_audit_trigger_label) values ('acme/e4', '   ')`,
          owner`insert into ci_gate_policies (repo, llm_audit_sensitive_paths) values ('acme/e5', '{}'::jsonb)`,
          owner`insert into ci_gate_policies (repo, llm_audit_per_pr_budget_micros) values ('acme/e6', 25000001)`,
          owner`insert into ci_gate_policies (repo, llm_audit_per_pr_budget_micros) values ('acme/e7', -1)`,
          owner`insert into ci_gate_policies (repo, llm_audit_monthly_budget_micros) values ('acme/e8', 100000001)`,
          owner`insert into ci_gate_policies (repo, llm_audit_block_on) values ('acme/e9', 'all')`,
          owner`insert into ci_gate_policies (repo, llm_audit_release_branches) values ('acme/e10', '"main"'::jsonb)`,
          owner`update deep_audit_runs set diff_hash = 'not-a-sha256' where id = ${preRun!.id}`,
          owner`update deep_audit_runs set trigger_source = 'webhook' where id = ${preRun!.id}`,
          owner`update deep_audit_runs set ci_context = '[]'::jsonb where id = ${preRun!.id}`,
        ]) {
          await expect(badWrite).rejects.toMatchObject({ code: '23514' });
        }

        // Partial indexes exist on deep_audit_runs.
        const indexes = await owner<{ indexname: string }[]>`
          select indexname from pg_indexes
          where tablename = 'deep_audit_runs'
            and indexname in ('deep_audit_runs_ci_cache', 'deep_audit_runs_ci_month')
          order by indexname`;
        expect(indexes.map((r) => r.indexname)).toEqual([
          'deep_audit_runs_ci_cache',
          'deep_audit_runs_ci_month',
        ]);

        // Least-privilege grants: panoptes_app has SELECT/INSERT/UPDATE (no DELETE/TRUNCATE);
        // panoptes_scanner has SELECT only (no INSERT/UPDATE/DELETE/TRUNCATE).
        expect(
          await owner`
            select
              has_table_privilege('panoptes_app', 'public.ci_gate_policies', 'SELECT') as app_sel,
              has_table_privilege('panoptes_app', 'public.ci_gate_policies', 'INSERT') as app_ins,
              has_table_privilege('panoptes_app', 'public.ci_gate_policies', 'UPDATE') as app_upd,
              has_table_privilege('panoptes_app', 'public.ci_gate_policies', 'DELETE') as app_del,
              has_table_privilege('panoptes_app', 'public.ci_gate_policies', 'TRUNCATE') as app_trunc,
              has_table_privilege('panoptes_scanner', 'public.ci_gate_policies', 'SELECT') as sc_sel,
              has_table_privilege('panoptes_scanner', 'public.ci_gate_policies', 'INSERT') as sc_ins,
              has_table_privilege('panoptes_scanner', 'public.ci_gate_policies', 'UPDATE') as sc_upd,
              has_table_privilege('panoptes_scanner', 'public.ci_gate_policies', 'DELETE') as sc_del,
              has_table_privilege('panoptes_scanner', 'public.ci_gate_policies', 'TRUNCATE') as sc_trunc`
        ).toEqual([
          {
            app_sel: true,
            app_ins: true,
            app_upd: true,
            app_del: false,
            app_trunc: false,
            sc_sel: true,
            sc_ins: false,
            sc_upd: false,
            sc_del: false,
            sc_trunc: false,
          },
        ]);
      });
    }));

  it('upgrades to 0081_architecture_snapshots atomically with commit dedupe index, check constraints, and append-only grants', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0081_architecture_snapshots.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0081_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);
        expect(await owner`select to_regclass('architecture_snapshots') as tbl`).toEqual([
          { tbl: null },
        ]);

        // Atomic rollback test: a broken migration after 0081 rolls back 0081 too.
        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0082_rollback_test.sql');
        await writeFile(bad, 'select 1/0;');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0082_rollback_test.sql');
        expect(await owner`select to_regclass('architecture_snapshots') as tbl`).toEqual([
          { tbl: null },
        ]);
        await rm(bad);

        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        const commit1 = 'a'.repeat(40);
        const hash1 = '1'.repeat(64);
        const [inserted] = await owner<{ id: string }[]>`
          insert into architecture_snapshots (repo, branch, commit, snapshot_hash)
          values ('demo/api-service', 'main', ${commit1}, ${hash1})
          returning id`;
        expect(inserted?.id).toBeTruthy();

        // Unique deduplication index on (repo, branch, commit) rejects duplicate commits.
        await expect(
          owner`
            insert into architecture_snapshots (repo, branch, commit, snapshot_hash)
            values ('demo/api-service', 'main', ${commit1}, ${hash1})`
        ).rejects.toMatchObject({ code: '23505' });

        // Check constraints reject invalid repo paths, empty/oversized branch, bad commit/hash, and malformed jsonb types.
        for (const badWrite of [
          owner`insert into architecture_snapshots (repo, branch, commit, snapshot_hash)
            values ('demo/../escape', 'main', ${'b'.repeat(40)}, ${hash1})`,
          owner`insert into architecture_snapshots (repo, branch, commit, snapshot_hash)
            values ('demo/api-service', '', ${'b'.repeat(40)}, ${hash1})`,
          owner`insert into architecture_snapshots (repo, branch, commit, snapshot_hash)
            values ('demo/api-service', 'main', 'not-a-sha', ${hash1})`,
          owner`insert into architecture_snapshots (repo, branch, commit, snapshot_hash)
            values ('demo/api-service', 'main', ${'b'.repeat(40)}, 'short-hash')`,
          owner`insert into architecture_snapshots (repo, branch, commit, snapshot_hash, routes)
            values ('demo/api-service', 'main', ${'b'.repeat(40)}, ${hash1}, '{}'::jsonb)`,
          owner`insert into architecture_snapshots (repo, branch, commit, snapshot_hash, summary)
            values ('demo/api-service', 'main', ${'b'.repeat(40)}, ${hash1}, '[]'::jsonb)`,
        ]) {
          await expect(badWrite).rejects.toMatchObject({ code: '23514' });
        }

        // Least-privilege append-only grants: both panoptes_app and panoptes_scanner have
        // SELECT, INSERT only (NO UPDATE, DELETE, TRUNCATE).
        expect(
          await owner`
            select
              has_table_privilege('panoptes_app', 'public.architecture_snapshots', 'SELECT') as app_sel,
              has_table_privilege('panoptes_app', 'public.architecture_snapshots', 'INSERT') as app_ins,
              has_table_privilege('panoptes_app', 'public.architecture_snapshots', 'UPDATE') as app_upd,
              has_table_privilege('panoptes_app', 'public.architecture_snapshots', 'DELETE') as app_del,
              has_table_privilege('panoptes_app', 'public.architecture_snapshots', 'TRUNCATE') as app_trunc,
              has_table_privilege('panoptes_scanner', 'public.architecture_snapshots', 'SELECT') as sc_sel,
              has_table_privilege('panoptes_scanner', 'public.architecture_snapshots', 'INSERT') as sc_ins,
              has_table_privilege('panoptes_scanner', 'public.architecture_snapshots', 'UPDATE') as sc_upd,
              has_table_privilege('panoptes_scanner', 'public.architecture_snapshots', 'DELETE') as sc_del,
              has_table_privilege('panoptes_scanner', 'public.architecture_snapshots', 'TRUNCATE') as sc_trunc`
        ).toEqual([
          {
            app_sel: true,
            app_ins: true,
            app_upd: false,
            app_del: false,
            app_trunc: false,
            sc_sel: true,
            sc_ins: true,
            sc_upd: false,
            sc_del: false,
            sc_trunc: false,
          },
        ]);
      });
    }));

  it('upgrades to 0082 atomically allowing litellm across model_provider_secrets, model_settings, and model_calls', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0082_litellm_provider.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0082_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);

        const iv = Buffer.alloc(12, 4);
        const ct = Buffer.alloc(32, 5);
        const tag = Buffer.alloc(16, 6);
        const fp = 'e'.repeat(64);

        await expect(
          owner`insert into model_provider_secrets
            (provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint, endpoint_url, zdr_enforced, default_model)
            values ('litellm', 1, ${iv}, ${ct}, ${tag}, 'sk-...1234', ${fp}, 'https://gateway.example.com', false, 'litellm/review-standard')`
        ).rejects.toMatchObject({ code: '23514' });
        await expect(
          owner`update model_settings set active_provider = 'litellm'`
        ).rejects.toMatchObject({ code: '23514' });
        await expect(
          owner`insert into model_calls
            (provider, profile, purpose, router, requested_models, state, reserved_micros, actor_kind, reserved_at)
            values ('litellm', 'triage', 'job:pre82', 'pinned', array['litellm/review-standard'], 'reserved', 1000, 'system', now())`
        ).rejects.toMatchObject({ code: '23514' });

        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0083_rollback_test.sql');
        await writeFile(bad, 'select 1/0;');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0083_rollback_test.sql');
        await expect(
          owner`update model_settings set active_provider = 'litellm'`
        ).rejects.toMatchObject({ code: '23514' });

        await rm(bad);
        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        await owner`insert into model_provider_secrets
          (provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint, endpoint_url, zdr_enforced, default_model, metadata)
          values ('litellm', 1, ${iv}, ${ct}, ${tag}, 'sk-...1234', ${fp}, 'https://gateway.example.com', false, 'litellm/review-standard', '{"wire_protocol":"openai","reasoning_effort":"none"}'::jsonb)`;
        await owner`update model_settings set active_provider = 'litellm'`;
        await owner`insert into model_calls
          (provider, profile, purpose, router, requested_models, state, reserved_micros, actor_kind, reserved_at)
          values ('litellm', 'triage', 'job:post82', 'pinned', array['litellm/review-standard'], 'reserved', 1000, 'system', now())`;
        await expect(
          owner`update model_settings set active_provider = 'unknown_provider'`
        ).rejects.toMatchObject({ code: '23514' });

        // The address an attestation was given for: absent on older rows, and always a clean URL.
        expect(await owner`select bound_endpoint_url from model_provider_secrets`).toEqual([
          { bound_endpoint_url: null },
        ]);
        await owner`update model_provider_secrets
          set bound_endpoint_url = 'https://gateway.example.com/proxy'`;
        for (const bad of ['gateway.example.com', 'https://a b', 'https://' + 'a'.repeat(500)]) {
          await expect(
            owner`update model_provider_secrets set bound_endpoint_url = ${bad}`
          ).rejects.toMatchObject({ code: '23514' });
        }

        const [person] = await owner<{ id: string }[]>`
          insert into accounts (email, display_name, role)
          values ('search@example.test', 'Example', 'member') returning id`;
        const fallback = (reason: string) => owner`
          insert into security_searches
            (account_id, question, state, mode, fallback_reason, plan, created_at, finished_at)
          values (${person!.id}, 'open findings', 'done', 'fallback', ${reason}, '{}', now(), now())`;
        await fallback('zdr_not_enforced');
        await expect(fallback('unknown_reason')).rejects.toMatchObject({ code: '23514' });
      });
    }));

  it('upgrades to 0083 atomically with license_policies, license_ignore_rules, and least-privilege grants', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0083_license_policies.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0083_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);

        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0084_rollback_test.sql');
        await writeFile(bad, 'select 1/0;');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0084_rollback_test.sql');
        await rm(bad);

        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        const insertPolicy = (target: string) => owner<{ id: string }[]>`
          insert into license_policies (
            scope_kind, scope_target, distribution_context, permissive_action,
            weak_copyleft_action, strong_copyleft_action, network_copyleft_action,
            prohibited_action, unknown_action)
          values ('repo', ${target}, 'distributed_customer', 'allow', 'warn', 'deny', 'deny',
                  'deny', 'warn')
          returning id`;
        const [policy] = await insertPolicy('demo/api-service');
        expect(policy?.id).toBeTruthy();
        // A policy says what it does: no column falls back to an action nobody chose.
        await expect(
          owner`
            insert into license_policies (scope_kind, scope_target)
            values ('repo', 'demo/other')`
        ).rejects.toMatchObject({ code: '23502' });

        // Rejects empty match criteria on license_ignore_rules.
        await expect(
          owner`
            insert into license_ignore_rules (rationale, expires_at)
            values ('missing scope criteria', now() + interval '30 days')`
        ).rejects.toMatchObject({ code: '23514' });

        await owner`
          insert into license_ignore_rules
            (policy_id, package_pattern, license_pattern, rationale, expires_at)
          values (${policy!.id}, 'k6*', 'AGPL-*', 'Internal load testing only',
                  now() + interval '30 days')`;

        // A rule has an end, and one repository has one policy however its name is written.
        for (const expiry of [null, '-1 days', '400 days']) {
          await expect(
            owner`
              insert into license_ignore_rules (package_pattern, rationale, expires_at)
              values ('k6*', 'Never reviewed again', now() + ${expiry}::interval)`
          ).rejects.toMatchObject({ code: expiry === null ? '23502' : '23514' });
        }
        await expect(insertPolicy('Demo/Api-Service')).rejects.toMatchObject({ code: '23505' });

        expect(
          await owner`
            select
              has_table_privilege('panoptes_app', 'public.license_policies', 'SELECT') as app_pol_sel,
              has_table_privilege('panoptes_app', 'public.license_policies', 'INSERT') as app_pol_ins,
              has_table_privilege('panoptes_app', 'public.license_policies', 'UPDATE') as app_pol_upd,
              has_table_privilege('panoptes_app', 'public.license_policies', 'DELETE') as app_pol_del,
              has_table_privilege('panoptes_scanner', 'public.license_policies', 'SELECT') as sc_pol_sel,
              has_table_privilege('panoptes_scanner', 'public.license_policies', 'INSERT') as sc_pol_ins,
              has_table_privilege('panoptes_app', 'public.license_ignore_rules', 'DELETE') as app_ign_del,
              has_table_privilege('panoptes_scanner', 'public.license_ignore_rules', 'SELECT') as sc_ign_sel,
              has_column_privilege('panoptes_scanner', 'public.license_ignore_rules', 'hit_count', 'UPDATE') as sc_ign_hit_upd,
              has_column_privilege('panoptes_scanner', 'public.license_ignore_rules', 'last_evaluated_at', 'UPDATE') as sc_ign_eval_upd,
              has_column_privilege('panoptes_scanner', 'public.license_ignore_rules', 'evaluated_on', 'UPDATE') as sc_ign_on_upd,
              has_column_privilege('panoptes_scanner', 'public.license_ignore_rules', 'expires_at', 'UPDATE') as sc_ign_exp_upd,
              has_column_privilege('panoptes_scanner', 'public.license_ignore_rules', 'rationale', 'UPDATE') as sc_ign_rat_upd`
        ).toEqual([
          {
            app_pol_sel: true,
            app_pol_ins: true,
            app_pol_upd: true,
            app_pol_del: false,
            sc_pol_sel: true,
            sc_pol_ins: false,
            app_ign_del: false,
            sc_ign_sel: true,
            sc_ign_hit_upd: true,
            sc_ign_eval_upd: true,
            sc_ign_on_upd: true,
            sc_ign_exp_upd: false,
            sc_ign_rat_upd: false,
          },
        ]);
      });
    }));

  const upgradeTo = async (owner: Sql, name: string) => {
    await temporaryDirectory(async (dir) => {
      const names = (await readdir(MIGRATIONS_DIR)).filter((n) => n.endsWith('.sql'));
      const copy = async (n: string) =>
        writeFile(join(dir, n), await readFile(join(MIGRATIONS_DIR, n)));
      for (const earlier of names.filter((n) => n < name)) await copy(earlier);
      await migrate(owner, dir);
      await copy(name);
      expect(await migrate(owner, dir)).toEqual([name]);
    });
  };
  const vulnIds = [
    'CVE-2026-9000',
    'CVE-2026-90001',
    'GHSA-35jh-r3h4-6jhm',
    'cve-2026-90001',
    'CVE-2026-900',
    `CVE-2026-${'9'.repeat(20)}`,
    'CVE-2026-90001\n',
    'GHSA-35JH-R3H4-6JHM',
    'GHSA-1111-2222-3333',
    'SEC-100',
  ];

  it('upgrades to 0084 with per-account claims, no invented trust level, and least-privilege grants', () =>
    withEmptyTestDb(async (owner) => {
      await upgradeTo(owner, '0084_fleet_patch_inventory.sql');

      const [account] = await owner<{ id: string; ingest_token_ids: string[] }[]>`
        insert into cloud_accounts (provider, account_key, display_name)
        values ('gcp', 'acme-cloud', 'Acme Cloud')
        returning id, ingest_token_ids, exclude_path_globs`;
      expect(account).toMatchObject({ ingest_token_ids: [], exclude_path_globs: [] });
      const [software] = await owner<{ id: string }[]>`
        insert into software_catalog (purl, ecosystem, package_name, version)
        values ('pkg:npm/clean-util@2.0.0', 'npm', 'clean-util', '2.0.0') returning id`;
      const claim = (vulnId: string) => owner`
        insert into software_cves (software_id, cloud_account_id, vuln_id, first_seen_at, last_seen_at)
        values (${software!.id}, ${account!.id}, ${vulnId}, now(), now())`;
      for (const id of vulnIds) {
        const stored = await claim(id).then(
          () => true,
          (error: unknown) => {
            expect(error).toMatchObject({ code: '23514' });
            return false;
          }
        );
        expect(stored, JSON.stringify(id)).toBe(VULN_ID_PATTERN.test(id));
      }
      await expect(claim('CVE-2026-90001')).rejects.toMatchObject({ code: '23505' });

      const [resource] = await owner<{ id: string }[]>`
        insert into cloud_resources (cloud_account_id, provider, resource_kind, resource_uid, name)
        values (${account!.id}, 'gcp', 'vm_instance', 'app-01', 'app-01') returning id`;
      expect(
        await owner`
          insert into cloud_resource_metadata (cloud_resource_id, cloud_project)
          values (${resource!.id}, 'acme-prod')
          returning trust_level, trust_level_source, excluded, os_build_source, software_snapshot_at`
      ).toEqual([
        {
          trust_level: null,
          trust_level_source: 'default',
          excluded: false,
          os_build_source: null,
          software_snapshot_at: null,
        },
      ]);

      const rule = (columns: Record<string, unknown>) =>
        owner`insert into resource_classification_rules ${owner({
          name: 'rule',
          priority: 1,
          ...columns,
        })}`;
      for (const columns of [
        { trust_level: 'tl1' },
        { match_name: 'app-*' },
        { match_label_key: 'env', trust_level: 'tl1' },
        { match_label_value: 'prod', match_name: 'app-*', trust_level: 'tl1' },
        { match_name: 'app-*', trust_level: 'tl1', priority: 0 },
      ]) {
        await expect(rule(columns), JSON.stringify(columns)).rejects.toMatchObject({
          code: '23514',
        });
      }
      await rule({ match_name: 'app-*', excluded: true });
      await expect(rule({ match_name: 'db-*', excluded: true })).rejects.toMatchObject({
        code: '23505',
      });

      const tables = [
        'software_catalog',
        'software_cves',
        'cloud_resource_metadata',
        'cloud_resource_software',
        'workload_bindings',
        'inventory_settings',
        'resource_classification_rules',
        'rollout_profiles',
        'rescan_requests',
      ];
      expect(
        await owner`
          select name,
                 has_table_privilege('panoptes_app', 'public.' || name, 'SELECT') as app_select,
                 has_table_privilege('panoptes_app', 'public.' || name, 'INSERT') as app_insert,
                 has_table_privilege('panoptes_app', 'public.' || name, 'UPDATE') as app_update,
                 has_table_privilege('panoptes_app', 'public.' || name, 'DELETE, TRUNCATE')
                   as app_delete,
                 has_table_privilege('panoptes_scanner', 'public.' || name,
                   'SELECT, INSERT, UPDATE, DELETE, TRUNCATE') as scanner_any
          from unnest(${tables}::text[]) as name order by name`
      ).toEqual(
        tables.sort().map((name) => ({
          name,
          app_select: true,
          app_insert: true,
          app_update: true,
          app_delete: false,
          scanner_any: false,
        }))
      );
    }));

  it('upgrades to 0085 with lower-only severity, one live rating per scope, guarded approval, and no scanner access', () =>
    withEmptyTestDb(async (owner) => {
      await upgradeTo(owner, '0085_cve_exploitability_and_advisories.sql');

      const analysis = (raw: string | null, effective: string | null) => owner`
        insert into cve_exploitability_analyses
          (cve_id, resource_group, package_name, raw_severity, effective_severity, rating, source,
           confidence, kev_state, actor_kind)
        values ('CVE-2026-90001', 'pool-a', 'linux-kernel', ${raw}, ${effective},
                'p2_not_exploitable', 'deterministic_rule', 'high', 'unknown', 'system')`;
      await expect(analysis('medium', 'critical')).rejects.toMatchObject({ code: '23514' });
      for (const [raw, effective] of [
        [null, 'medium'],
        ['critical', null],
      ] as const) {
        await expect(analysis(raw, effective)).rejects.toMatchObject({
          code: '23514',
          constraint_name: 'cve_exploitability_severity_known_check',
        });
      }
      await analysis('critical', 'medium');
      await expect(analysis('critical', 'medium')).rejects.toMatchObject({ code: '23505' });
      await owner`update cve_exploitability_analyses set superseded_at = now()`;
      await analysis('critical', 'medium');
      await owner`update cve_exploitability_analyses set superseded_at = now()`;
      await analysis(null, null);

      for (const id of vulnIds) {
        const stored = await owner`
          insert into cve_exploitability_ratings (cve_id, rating, rationale, review_by)
          values (${id}, 'p1_unknown', 'Under review', now())`.then(
          () => true,
          (error: unknown) => {
            expect(error).toMatchObject({ code: '23514' });
            return false;
          }
        );
        expect(stored, JSON.stringify(id)).toBe(VULN_ID_PATTERN.test(id));
      }

      const longest = await owner`
        insert into cve_exploitability_analyses
          (cve_id, resource_group, package_name, raw_severity, effective_severity, rating, source,
           confidence, kev_state, actor_kind)
        values ('CVE-2026-90001', repeat('p', 128) || '::' || repeat('g', 200), repeat('n', 200),
                'high', 'high', 'p1_unknown', 'deterministic_rule', 'low', 'unknown', 'system')
        returning exposure, resources_by_rating, risk_score`;
      expect(longest).toEqual([{ exposure: 'unknown', resources_by_rating: {}, risk_score: null }]);

      const rating = (fields: Record<string, unknown>) => owner`
        insert into cve_exploitability_ratings ${owner({
          cve_id: 'CVE-2026-90002',
          rating: 'p2_not_exploitable',
          rationale: 'Under review',
          created_at: new Date('2026-12-01T00:00:00Z'),
          review_by: new Date('2027-01-01T00:00:00Z'),
          ...fields,
        })}`;
      const refused = (constraint_name: string) => ({ code: '23514', constraint_name });
      await expect(
        rating({ rating: 'p1_unknown', lower_only_target_severity: 'info' })
      ).rejects.toMatchObject(refused('cve_exploitability_ratings_target_check'));
      for (const review_by of [
        '9999-12-31T00:00:00Z',
        '2028-01-06T00:00:00Z',
        '2020-01-01T00:00:00Z',
      ]) {
        await expect(rating({ review_by: new Date(review_by) })).rejects.toMatchObject(
          refused('cve_exploitability_ratings_review_by_check')
        );
      }
      await expect(rating({ revoked_at: new Date() })).rejects.toMatchObject(
        refused('cve_exploitability_ratings_revocation_check')
      );
      await rating({ resource_pattern: 'App-01', review_by: new Date('2028-01-05T00:00:00Z') });
      await expect(rating({ resource_pattern: 'app-01' })).rejects.toMatchObject({ code: '23505' });
      await rating({ resource_pattern: 'app-01', shadow_only: true });
      await rating({ package_pattern: 'app-01' });
      await owner`update cve_exploitability_ratings
        set revoked_at = now(), revocation_reason = 'Replaced' where resource_pattern = 'App-01'`;
      await rating({ resource_pattern: 'app-01' });
      const wide = String.fromCodePoint(0x1f600);
      await rating({
        package_pattern: wide.repeat(200),
        path_pattern: wide.repeat(300),
        resource_pattern: wide.repeat(400),
      });

      const draft = (hash: string | null, state: string) => owner`
        insert into public_advisory_drafts
          (slug, published_date, cve_ids, status, title, affects, customer_action, description,
           markdown_body, content_hash, redaction_passed, approval_state)
        values ('test-slug', '2026-12-23', array['CVE-2026-90001'], 'under_review',
                'CVE-2026-90001: Test', 'kernel', 'None', 'desc', 'body content here', ${hash},
                false, ${state})`;
      const hash = 'a'.repeat(64);
      await expect(draft(hash, 'approved')).rejects.toMatchObject({
        code: '23514',
        constraint_name: 'public_advisory_approved_requires_redaction_check',
      });
      await expect(draft(null, 'draft')).rejects.toMatchObject({ code: '23502' });
      await expect(draft('A'.repeat(64), 'draft')).rejects.toMatchObject({ code: '23514' });
      await draft(hash, 'draft');

      await owner`
        insert into advisory_settings
          (heading_what_is_it, heading_are_systems_affected, heading_what_we_did, heading_what_to_do)
        values ('What is it?', 'Are you affected?', 'What we did', 'What to do')`;
      await expect(
        owner`insert into advisory_settings select * from advisory_settings`
      ).rejects.toMatchObject({ code: '23505' });

      expect(
        await owner`
          select t.name,
            has_table_privilege('panoptes_scanner', 'public.' || t.name,
              'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
              or has_any_column_privilege('panoptes_scanner', 'public.' || t.name,
                'SELECT, INSERT, UPDATE, REFERENCES') as scanner_any,
            has_table_privilege('panoptes_app', 'public.' || t.name, 'SELECT')
              and has_table_privilege('panoptes_app', 'public.' || t.name, 'INSERT')
              and has_table_privilege('panoptes_app', 'public.' || t.name, 'UPDATE') as app_write,
            has_table_privilege('panoptes_app', 'public.' || t.name, 'DELETE, TRUNCATE') as app_delete
          from unnest(array['advisory_settings', 'cve_exploitability_analyses',
            'cve_exploitability_rating_exposures', 'cve_exploitability_ratings',
            'cve_exploitation_reports', 'cve_exposed_service_reports', 'cve_review_marks',
            'cve_review_resources', 'cve_review_state', 'public_advisory_drafts']) as t(name)`
      ).toEqual(
        [
          'advisory_settings',
          'cve_exploitability_analyses',
          'cve_exploitability_rating_exposures',
          'cve_exploitability_ratings',
          'cve_exploitation_reports',
          'cve_exposed_service_reports',
          'cve_review_marks',
          'cve_review_resources',
          'cve_review_state',
          'public_advisory_drafts',
        ].map((name) => ({
          name,
          scanner_any: false,
          app_write: true,
          app_delete: name === 'cve_review_marks',
        }))
      );
      expect(
        await owner`select has_table_privilege('panoptes_app', 'public.cve_review_marks', 'TRUNCATE')
          as app_truncate`
      ).toEqual([{ app_truncate: false }]);
      await expect(
        owner`insert into cve_review_state (cve_id, due_at) values ('CVE-2026-90001', now())`
      ).rejects.toMatchObject({
        code: '23514',
        constraint_name: 'cve_review_state_waiting_check',
      });
      expect(
        await owner`select proname, prosecdef, proconfig from pg_catalog.pg_proc
          where proname in ('note_claim_changes', 'note_software_changes', 'note_catalog_changes')
          order by 1`
      ).toEqual(
        ['note_catalog_changes', 'note_claim_changes', 'note_software_changes'].map((proname) => ({
          proname,
          prosecdef: false,
          proconfig: ['search_path=pg_catalog'],
        }))
      );
    }));

  it('gives every table a backup policy and lists parents before children', () =>
    withRuntimeTestDb(async (_app, owner) => {
      const source = await readFile(join(MIGRATIONS_DIR, '../../../scripts/backup.mjs'), 'utf8');
      const listed = (name: string) =>
        [
          ...(source.split(`export const ${name} = [`)[1]?.split('];')[0] ?? '').matchAll(
            /'(\w+)'/g
          ),
        ].map((match) => match[1]!);
      const saved = listed('tables');
      const present = await owner<{ name: string }[]>`
        select cls.relname as name
        from pg_catalog.pg_class cls
        where cls.relnamespace = 'public'::regnamespace
          and cls.relkind in ('r', 'p')
          and not cls.relispartition`;
      const omittedList = listed('omitted');
      expect([...saved, ...omittedList].sort()).toEqual(present.map((t) => t.name).sort());
      const partitionParents = await owner<{ child: string; parent: string }[]>`
        select child.relname as child, parent.relname as parent
        from pg_catalog.pg_inherits inh
        join pg_catalog.pg_class child on child.oid = inh.inhrelid
        join pg_catalog.pg_class parent on parent.oid = inh.inhparent
        where child.relnamespace = 'public'::regnamespace
          and child.relkind in ('r', 'p')
          and child.relispartition`;
      for (const { child, parent } of partitionParents) {
        expect(omittedList, `partition ${child} parent ${parent}`).toContain(parent);
      }
      const references = await owner<{ child: string; parent: string }[]>`
        select conrelid::regclass::text as child, confrelid::regclass::text as parent
        from pg_constraint where contype = 'f' and conrelid <> confrelid`;
      const early = references.filter(
        ({ child, parent }) =>
          saved.includes(child) &&
          saved.includes(parent) &&
          saved.indexOf(child) < saved.indexOf(parent)
      );
      expect(early).toEqual([]);
    }));

  it('upgrades to 0086 atomically, off by default, and refuses a ticket row that hides its state', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0086_enterprise_jira_sync.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0086_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);

        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0087_rollback_test.sql');
        await writeFile(bad, 'select 1/0;');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0087_rollback_test.sql');
        await rm(bad);

        expect(await migrate(owner, dir)).toEqual([step]);
        const [policy] = await owner<{ id: string; enabled: boolean; mode: string }[]>`
          insert into ticketing_sync_policies (name, project_key) values ('Northwind Ledger', 'SEC')
          returning id, enabled, mode`;
        expect(policy).toMatchObject({ enabled: false, mode: 'preview' });
        const violates = (code: string) => ({ code });
        // Live mode without what an administrator approved.
        await expect(owner`update ticketing_sync_policies set mode = 'live'`).rejects.toMatchObject(
          violates('23514')
        );
        await expect(
          owner`update ticketing_sync_policies set lease_id = gen_random_uuid()`
        ).rejects.toMatchObject(violates('23514'));

        const link = (over: Record<string, string | null> = {}) => owner<{ id: string }[]>`
          insert into ticketing_sync_links ${owner({
            policy_id: policy!.id,
            group_key: 'a'.repeat(64),
            group_label: 'edge',
            marker: `panoptes-${'1'.repeat(24)}`,
            site_url: 'https://acme.atlassian.net',
            project_key: 'SEC',
            external_issue_key: 'SEC-100',
            state: 'open',
            original_severity: 'high',
            ...over,
          })} returning id`;
        const [first] = await link();
        const other = { group_key: 'b'.repeat(64), marker: `panoptes-${'2'.repeat(24)}` };
        for (const [over, code] of [
          // The same ticket, group or marker twice.
          [other, '23505'],
          [{ marker: other.marker, external_issue_key: 'SEC-101' }, '23505'],
          [{ group_key: other.group_key, external_issue_key: 'SEC-101' }, '23505'],
          // A tracked ticket with no key, or a closed one with no date.
          [{ ...other, external_issue_key: null }, '23514'],
          [{ ...other, external_issue_key: 'SEC-101', state: 'closed_manual' }, '23514'],
          [
            { ...other, external_issue_key: 'SEC-101', site_url: 'https://acme.example/x' },
            '23514',
          ],
        ] as const) {
          await expect(link(over), JSON.stringify(over)).rejects.toMatchObject(violates(code));
        }
        await link({ ...other, external_issue_key: null, state: 'create_unknown' });

        const [resource] = await owner<{ id: string }[]>`
          with account as (
            insert into cloud_accounts (provider, account_key, display_name)
            values ('gcp', 'acme-prod', 'Acme Cloud') returning id)
          insert into cloud_resources (cloud_account_id, provider, resource_kind, resource_uid, name)
          select id, 'gcp', 'vm_instance', 'uid-1', 'app-01' from account returning id`;
        const item = (name = 'openssl') => owner`
          insert into ticketing_sync_items
            (policy_id, link_id, vuln_id, claimed_as, cloud_resource_id, resource_uid,
             resource_name, software_ids, package_name, installed_versions, source_layer,
             original_severity, kev_state, first_detected, affected_at, state_reason,
             state_changed_at)
          values (${policy!.id}, ${first!.id}, 'CVE-2026-90001', '{CVE-2026-90001}',
                  ${resource!.id}, 'uid-1', 'app-01', '{}', ${name}, '{3.0.1}', 'os_package',
                  'high', 'unknown', '2026-12-01', now(), 'affected', now())`;
        await item();
        for (const name of ['openssl', 'OpenSSL']) {
          await expect(item(name)).rejects.toMatchObject(violates('23505'));
        }
        await owner`update ticketing_sync_items set superseded_at = now()`;
        await item();

        const privileges = await owner<{ role: string; name: string; held: string }[]>`
          select r.role, t.name, string_agg(p.name, ',' order by p.name) as held
          from (values ('panoptes_app'), ('panoptes_scanner')) r(role)
          cross join (values ('policies'), ('links'), ('items'), ('runs'), ('run_actions')) t(name)
          cross join (values ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE'), ('TRUNCATE')) p(name)
          where has_table_privilege(r.role, 'public.ticketing_sync_' || t.name, p.name)
          group by 1, 2 order by 1, 2`;
        expect([...privileges]).toEqual(
          (
            [
              ['items', 'INSERT,SELECT,UPDATE'],
              ['links', 'INSERT,SELECT,UPDATE'],
              ['policies', 'INSERT,SELECT,UPDATE'],
              ['run_actions', 'INSERT,SELECT'],
              ['runs', 'INSERT,SELECT'],
            ] as const
          ).map(([name, held]) => ({ role: 'panoptes_app', name, held }))
        );
      });
    }));

  it('upgrades to 0087_behavioral_intelligence atomically with constraints, indexes, and least-privilege grants', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0087_behavioral_intelligence.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0087_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);
        expect(
          await owner`
            select
              to_regclass('public.behavioral_profiles') as profiles,
              to_regclass('public.behavioral_campaigns') as campaigns,
              to_regclass('public.behavioral_insights') as insights`
        ).toEqual([{ profiles: null, campaigns: null, insights: null }]);

        // Atomic rollback test: a broken migration after 0087 rolls back 0087 completely.
        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0088_rollback_test.sql');
        await writeFile(bad, 'select 1/0;');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0088_rollback_test.sql');
        expect(
          await owner`
            select
              to_regclass('public.behavioral_profiles') as profiles,
              to_regclass('public.behavioral_campaigns') as campaigns,
              to_regclass('public.behavioral_insights') as insights`
        ).toEqual([{ profiles: null, campaigns: null, insights: null }]);
        await rm(bad);

        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        const [account] = await owner<{ id: string }[]>`
          insert into accounts (role, email, display_name)
          values ('admin', 'behavior-admin@example.test', 'Behavior Admin')
          returning id`;
        const [caseRow] = await owner<{ id: string }[]>`
          insert into cases (title, severity, written_by_kind)
          values ('Behavior escalation', 'high', 'system')
          returning id`;

        const t1 = new Date('2026-12-20T09:00:00.000Z');
        const t2 = new Date('2026-12-20T10:00:00.000Z');
        const tBefore = new Date('2026-12-20T08:00:00.000Z');

        // Valid inserts across all three behavioral tables (verifying v2 defaults too).
        const [profile] = await owner<
          {
            id: string;
            epistemic_uncertainty: number;
            mahalanobis_distance: number;
            counterfactuals: unknown[];
          }[]
        >`
          insert into behavioral_profiles (
            source, subject_kind, subject_id, window_name, anomaly_score,
            ml_pattern_class, ml_confidence, autoencoder_error, feature_vector,
            model_version, event_count
          )
          values (
            'northwind-api', 'user', 'user:alice@example.com', '24h', 82,
            'impossible_travel_hijack', 0.91, 1.45, '{"event_count_log1p":3.2}'::jsonb,
            'panoptes-behavioral-v2.0.0', 24
          )
          returning id, epistemic_uncertainty, mahalanobis_distance, counterfactuals`;
        expect(profile?.id).toBeTruthy();
        expect(profile?.epistemic_uncertainty).toBe(0);
        expect(profile?.mahalanobis_distance).toBe(0);
        expect(profile?.counterfactuals).toEqual([]);

        // All 4 new v2 classes and explicit uncertainty/OOD/counterfactual fields succeed.
        for (const [idx, cls] of (
          [
            'waf_evasion_origin_probe',
            'container_runtime_escape',
            'cloud_iam_control_plane_takeover',
            'ai_agent_mcp_abuse',
          ] as const
        ).entries()) {
          const [v2Profile] = await owner<
            {
              id: string;
              epistemic_uncertainty: number;
              mahalanobis_distance: number;
              counterfactuals: unknown[];
            }[]
          >`
            insert into behavioral_profiles (
              source, subject_kind, subject_id, window_name, anomaly_score,
              ml_pattern_class, ml_confidence, autoencoder_error,
              epistemic_uncertainty, mahalanobis_distance, feature_vector,
              counterfactuals, model_version, event_count
            )
            values (
              'northwind-api', 'user', ${`user:v2-${idx}@example.com`}, '24h', 88,
              ${cls}, 0.93, 1.9, 0.14, 4.25, '{"fft_beaconing_power":0.8}'::jsonb,
              '[{"feature":"novel_asn_ratio","score_delta":-18}]'::jsonb,
              'panoptes-behavioral-v2.0.0', 30
            )
            returning id, epistemic_uncertainty, mahalanobis_distance, counterfactuals`;
          expect(v2Profile?.id).toBeTruthy();
          expect(v2Profile?.epistemic_uncertainty).toBe(0.14);
          expect(v2Profile?.mahalanobis_distance).toBe(4.25);
          expect(v2Profile?.counterfactuals).toHaveLength(1);

          const [v2Camp] = await owner<{ id: string }[]>`
            insert into behavioral_campaigns (
              campaign_key, source, pattern_class, severity, title, summary,
              confidence, first_seen_at, last_seen_at
            )
            values (
              ${`camp:v2:${cls}`}, 'northwind-api', ${cls}, 'high',
              ${`Campaign ${cls}`}, 'Synthetic v2 campaign verification.',
              0.86, ${t1}, ${t2}
            )
            returning id`;
          expect(v2Camp?.id).toBeTruthy();

          const [v2Insight] = await owner<
            {
              id: string;
              epistemic_uncertainty: number;
              mahalanobis_distance: number;
              counterfactuals: unknown[];
            }[]
          >`
            insert into behavioral_insights (
              fingerprint, source, subject_kind, subject_id, pattern_class,
              severity, anomaly_score, ml_confidence, autoencoder_error,
              epistemic_uncertainty, mahalanobis_distance, counterfactuals,
              title, summary, model_version, first_seen_at, last_seen_at
            )
            values (
              ${`beh:fp:v2:${cls}`}, 'northwind-api', 'user', ${`user:v2-${idx}@example.com`},
              ${cls}, 'high', 88, 0.93, 1.9, 0.14, 4.25,
              '[{"feature":"novel_asn_ratio","score_delta":-18}]'::jsonb,
              ${`Insight ${cls}`}, 'Synthetic v2 insight verification.',
              'panoptes-behavioral-v2.0.0', ${t1}, ${t2}
            )
            returning id, epistemic_uncertainty, mahalanobis_distance, counterfactuals`;
          expect(v2Insight?.id).toBeTruthy();
          expect(v2Insight?.epistemic_uncertainty).toBe(0.14);
          expect(v2Insight?.mahalanobis_distance).toBe(4.25);
          expect(v2Insight?.counterfactuals).toHaveLength(1);
        }

        // Unique (source, subject_kind, subject_id, window_name) rejects duplicates.
        await expect(
          owner`
            insert into behavioral_profiles (
              source, subject_kind, subject_id, window_name, anomaly_score,
              ml_pattern_class, ml_confidence, autoencoder_error, feature_vector,
              model_version, event_count
            )
            values (
              'northwind-api', 'user', 'user:alice@example.com', '24h', 40,
              'benign_routine', 0.8, 0.2, '{}'::jsonb, 'behavioral-v1.0.0', 10
            )`
        ).rejects.toMatchObject({ code: '23505' });

        const [campaign] = await owner<{ id: string }[]>`
          insert into behavioral_campaigns (
            campaign_key, source, pattern_class, severity, title, summary,
            confidence, shared_indicators, actor_keys, insight_count,
            first_seen_at, last_seen_at
          )
          values (
            'camp:credential-spray:198.51.100.0/24', 'northwind-api',
            'credential_stuffing_spray', 'high', 'Coordinated credential spray',
            'Shared /24 network probed multiple user accounts.',
            0.88, '{"network":"198.51.100.0/24"}'::jsonb,
            array['user:alice@example.com', 'user:bob@example.com'], 2,
            ${t1}, ${t2}
          )
          returning id`;
        expect(campaign?.id).toBeTruthy();

        // Unique campaign_key rejects duplicates.
        await expect(
          owner`
            insert into behavioral_campaigns (
              campaign_key, source, pattern_class, severity, title, summary,
              confidence, first_seen_at, last_seen_at
            )
            values (
              'camp:credential-spray:198.51.100.0/24', 'northwind-api',
              'credential_stuffing_spray', 'medium', 'Dup', 'Duplicate campaign.',
              0.5, ${t1}, ${t2}
            )`
        ).rejects.toMatchObject({ code: '23505' });

        const [insight] = await owner<
          {
            id: string;
            epistemic_uncertainty: number;
            mahalanobis_distance: number;
            counterfactuals: unknown[];
          }[]
        >`
          insert into behavioral_insights (
            fingerprint, source, subject_kind, subject_id, pattern_class,
            severity, status, anomaly_score, ml_confidence, autoencoder_error,
            markov_surprise, beaconing_score, kill_chain_stages, mitre_techniques,
            title, summary, feature_attributions, evidence, event_ids,
            model_version, case_id, campaign_id, first_seen_at, last_seen_at,
            reviewed_by_account_id, reviewed_at, review_note
          )
          values (
            'beh:fp:001', 'northwind-api', 'api_key', 'key:ci-deploy-1',
            'lateral_token_abuse', 'critical', 'promoted_to_case', 94, 0.95, 2.1,
            0.78, 0.12, array['initial_access', 'privilege_escalation'],
            array['T1078', 'T1098'], 'API key used across novel ASNs',
            'Deploy key accessed sensitive routes from three unfamiliar networks.',
            '[{"feature":"novel_asn_ratio","contribution":0.42}]'::jsonb,
            '{"asn_count":3}'::jsonb, array[101, 102]::bigint[],
            'panoptes-behavioral-v2.0.0', ${caseRow!.id}, ${campaign!.id}, ${t1}, ${t2},
            ${account!.id}, ${t2}, 'Promoted to active case for verification.'
          )
          returning id, epistemic_uncertainty, mahalanobis_distance, counterfactuals`;
        expect(insight?.id).toBeTruthy();
        expect(insight?.epistemic_uncertainty).toBe(0);
        expect(insight?.mahalanobis_distance).toBe(0);
        expect(insight?.counterfactuals).toEqual([]);

        // Unique fingerprint rejects duplicates.
        await expect(
          owner`
            insert into behavioral_insights (
              fingerprint, source, subject_kind, subject_id, pattern_class,
              severity, anomaly_score, ml_confidence, autoencoder_error,
              title, summary, model_version, first_seen_at, last_seen_at
            )
            values (
              'beh:fp:001', 'northwind-api', 'user', 'user:bob', 'benign_routine',
              'low', 10, 0.9, 0.1, 'Dup', 'Duplicate.', 'behavioral-v1.0.0', ${t1}, ${t2}
            )`
        ).rejects.toMatchObject({ code: '23505' });

        // CHECK constraints reject control characters, out-of-range scores/floats, invalid enums,
        // malformed JSONB shapes, non-finite autoencoder_error, and inverted timestamps.
        for (const badWrite of [
          owner`insert into behavioral_profiles (source, subject_kind, subject_id, window_name, anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error, feature_vector, model_version, event_count)
            values ('bad\nsource', 'user', 'u1', '24h', 10, 'benign_routine', 0.5, 0.1, '{}'::jsonb, 'v1', 1)`,
          owner`insert into behavioral_profiles (source, subject_kind, subject_id, window_name, anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error, feature_vector, model_version, event_count)
            values ('s1', 'invalid_kind', 'u1', '24h', 10, 'benign_routine', 0.5, 0.1, '{}'::jsonb, 'v1', 1)`,
          owner`insert into behavioral_profiles (source, subject_kind, subject_id, window_name, anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error, feature_vector, model_version, event_count)
            values ('s1', 'user', 'u1', '14d', 10, 'benign_routine', 0.5, 0.1, '{}'::jsonb, 'v1', 1)`,
          owner`insert into behavioral_profiles (source, subject_kind, subject_id, window_name, anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error, feature_vector, model_version, event_count)
            values ('s1', 'user', 'u1', '24h', 101, 'benign_routine', 0.5, 0.1, '{}'::jsonb, 'v1', 1)`,
          owner`insert into behavioral_profiles (source, subject_kind, subject_id, window_name, anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error, feature_vector, model_version, event_count)
            values ('s1', 'user', 'u1', '24h', 10, 'unknown_class', 0.5, 0.1, '{}'::jsonb, 'v1', 1)`,
          owner`insert into behavioral_profiles (source, subject_kind, subject_id, window_name, anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error, feature_vector, model_version, event_count)
            values ('s1', 'user', 'u1', '24h', 10, 'benign_routine', 1.2, 0.1, '{}'::jsonb, 'v1', 1)`,
          owner`insert into behavioral_profiles (source, subject_kind, subject_id, window_name, anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error, feature_vector, model_version, event_count)
            values ('s1', 'user', 'u1', '24h', 10, 'benign_routine', 0.5, -0.01, '{}'::jsonb, 'v1', 1)`,
          owner`insert into behavioral_profiles (source, subject_kind, subject_id, window_name, anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error, feature_vector, model_version, event_count)
            values ('s1', 'user', 'u1', '24h', 10, 'benign_routine', 0.5, 'NaN'::double precision, '{}'::jsonb, 'v1', 1)`,
          owner`insert into behavioral_profiles (source, subject_kind, subject_id, window_name, anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error, feature_vector, model_version, event_count)
            values ('s1', 'user', 'u1', '24h', 10, 'benign_routine', 0.5, 'Infinity'::double precision, '{}'::jsonb, 'v1', 1)`,
          owner`insert into behavioral_profiles (source, subject_kind, subject_id, window_name, anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error, feature_vector, model_version, event_count)
            values ('s1', 'user', 'u1', '24h', 10, 'benign_routine', 0.5, 0.1, '[]'::jsonb, 'v1', 1)`,
          owner`insert into behavioral_profiles (source, subject_kind, subject_id, window_name, anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error, feature_vector, top_attributions, model_version, event_count)
            values ('s1', 'user', 'u1', '24h', 10, 'benign_routine', 0.5, 0.1, '{}'::jsonb, '{}'::jsonb, 'v1', 1)`,
          owner`insert into behavioral_profiles (source, subject_kind, subject_id, window_name, anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error, feature_vector, model_version, event_count)
            values ('s1', 'user', 'u1', '24h', 10, 'benign_routine', 0.5, 0.1, '{}'::jsonb, 'v1', -1)`,
          owner`insert into behavioral_profiles (source, subject_kind, subject_id, window_name, anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error, epistemic_uncertainty, feature_vector, model_version, event_count)
            values ('s1', 'user', 'u1', '24h', 10, 'benign_routine', 0.5, 0.1, -0.01, '{}'::jsonb, 'v2', 1)`,
          owner`insert into behavioral_profiles (source, subject_kind, subject_id, window_name, anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error, epistemic_uncertainty, feature_vector, model_version, event_count)
            values ('s1', 'user', 'u1', '24h', 10, 'benign_routine', 0.5, 0.1, 1.01, '{}'::jsonb, 'v2', 1)`,
          owner`insert into behavioral_profiles (source, subject_kind, subject_id, window_name, anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error, epistemic_uncertainty, feature_vector, model_version, event_count)
            values ('s1', 'user', 'u1', '24h', 10, 'benign_routine', 0.5, 0.1, 'NaN'::double precision, '{}'::jsonb, 'v2', 1)`,
          owner`insert into behavioral_profiles (source, subject_kind, subject_id, window_name, anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error, mahalanobis_distance, feature_vector, model_version, event_count)
            values ('s1', 'user', 'u1', '24h', 10, 'benign_routine', 0.5, 0.1, -0.1, '{}'::jsonb, 'v2', 1)`,
          owner`insert into behavioral_profiles (source, subject_kind, subject_id, window_name, anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error, mahalanobis_distance, feature_vector, model_version, event_count)
            values ('s1', 'user', 'u1', '24h', 10, 'benign_routine', 0.5, 0.1, 'NaN'::double precision, '{}'::jsonb, 'v2', 1)`,
          owner`insert into behavioral_profiles (source, subject_kind, subject_id, window_name, anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error, mahalanobis_distance, feature_vector, model_version, event_count)
            values ('s1', 'user', 'u1', '24h', 10, 'benign_routine', 0.5, 0.1, 'Infinity'::double precision, '{}'::jsonb, 'v2', 1)`,
          owner`insert into behavioral_profiles (source, subject_kind, subject_id, window_name, anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error, feature_vector, counterfactuals, model_version, event_count)
            values ('s1', 'user', 'u1', '24h', 10, 'benign_routine', 0.5, 0.1, '{}'::jsonb, '{}'::jsonb, 'v2', 1)`,
          owner`insert into behavioral_campaigns (campaign_key, source, pattern_class, severity, status, title, summary, confidence, first_seen_at, last_seen_at)
            values ('c1', 's1', 'credential_stuffing_spray', 'high', 'archived', 'T', 'S', 0.5, ${t1}, ${t2})`,
          owner`insert into behavioral_campaigns (campaign_key, source, pattern_class, severity, title, summary, confidence, first_seen_at, last_seen_at)
            values ('c2', 's1', 'credential_stuffing_spray', 'high', 'T', 'S', 0.5, ${t2}, ${tBefore})`,
          owner`insert into behavioral_campaigns (campaign_key, source, pattern_class, severity, title, summary, confidence, shared_indicators, first_seen_at, last_seen_at)
            values ('c3', 's1', 'credential_stuffing_spray', 'high', 'T', 'S', 0.5, '[]'::jsonb, ${t1}, ${t2})`,
          owner`insert into behavioral_insights (fingerprint, source, subject_kind, subject_id, pattern_class, severity, status, anomaly_score, ml_confidence, autoencoder_error, title, summary, model_version, first_seen_at, last_seen_at)
            values ('f1', 's1', 'user', 'u1', 'webhook_replay_flood', 'medium', 'closed', 50, 0.7, 0.2, 'T', 'S', 'v1', ${t1}, ${t2})`,
          owner`insert into behavioral_insights (fingerprint, source, subject_kind, subject_id, pattern_class, severity, anomaly_score, ml_confidence, autoencoder_error, markov_surprise, title, summary, model_version, first_seen_at, last_seen_at)
            values ('f2', 's1', 'user', 'u1', 'webhook_replay_flood', 'medium', 50, 0.7, 0.2, 1.5, 'T', 'S', 'v1', ${t1}, ${t2})`,
          owner`insert into behavioral_insights (fingerprint, source, subject_kind, subject_id, pattern_class, severity, anomaly_score, ml_confidence, autoencoder_error, beaconing_score, title, summary, model_version, first_seen_at, last_seen_at)
            values ('f3', 's1', 'user', 'u1', 'webhook_replay_flood', 'medium', 50, 0.7, 0.2, -0.1, 'T', 'S', 'v1', ${t1}, ${t2})`,
          owner`insert into behavioral_insights (fingerprint, source, subject_kind, subject_id, pattern_class, severity, anomaly_score, ml_confidence, autoencoder_error, title, summary, model_version, first_seen_at, last_seen_at, review_note)
            values ('f4', 's1', 'user', 'u1', 'webhook_replay_flood', 'medium', 50, 0.7, 0.2, 'T', 'S', 'v1', ${t1}, ${t2}, '   ')`,
          owner`insert into behavioral_insights (fingerprint, source, subject_kind, subject_id, pattern_class, severity, anomaly_score, ml_confidence, autoencoder_error, title, summary, model_version, first_seen_at, last_seen_at)
            values ('f5', 's1', 'user', 'u1', 'webhook_replay_flood', 'medium', 50, 0.7, 0.2, 'T', 'S', 'v1', ${t2}, ${tBefore})`,
          owner`insert into behavioral_insights (fingerprint, source, subject_kind, subject_id, pattern_class, severity, anomaly_score, ml_confidence, autoencoder_error, epistemic_uncertainty, title, summary, model_version, first_seen_at, last_seen_at)
            values ('f6', 's1', 'user', 'u1', 'ai_agent_mcp_abuse', 'high', 80, 0.85, 0.9, -0.05, 'T', 'S', 'v2', ${t1}, ${t2})`,
          owner`insert into behavioral_insights (fingerprint, source, subject_kind, subject_id, pattern_class, severity, anomaly_score, ml_confidence, autoencoder_error, epistemic_uncertainty, title, summary, model_version, first_seen_at, last_seen_at)
            values ('f7', 's1', 'user', 'u1', 'ai_agent_mcp_abuse', 'high', 80, 0.85, 0.9, 1.05, 'T', 'S', 'v2', ${t1}, ${t2})`,
          owner`insert into behavioral_insights (fingerprint, source, subject_kind, subject_id, pattern_class, severity, anomaly_score, ml_confidence, autoencoder_error, epistemic_uncertainty, title, summary, model_version, first_seen_at, last_seen_at)
            values ('f8', 's1', 'user', 'u1', 'ai_agent_mcp_abuse', 'high', 80, 0.85, 0.9, 'NaN'::double precision, 'T', 'S', 'v2', ${t1}, ${t2})`,
          owner`insert into behavioral_insights (fingerprint, source, subject_kind, subject_id, pattern_class, severity, anomaly_score, ml_confidence, autoencoder_error, mahalanobis_distance, title, summary, model_version, first_seen_at, last_seen_at)
            values ('f9', 's1', 'user', 'u1', 'container_runtime_escape', 'high', 80, 0.85, 0.9, -0.1, 'T', 'S', 'v2', ${t1}, ${t2})`,
          owner`insert into behavioral_insights (fingerprint, source, subject_kind, subject_id, pattern_class, severity, anomaly_score, ml_confidence, autoencoder_error, mahalanobis_distance, title, summary, model_version, first_seen_at, last_seen_at)
            values ('f10', 's1', 'user', 'u1', 'container_runtime_escape', 'high', 80, 0.85, 0.9, 'NaN'::double precision, 'T', 'S', 'v2', ${t1}, ${t2})`,
          owner`insert into behavioral_insights (fingerprint, source, subject_kind, subject_id, pattern_class, severity, anomaly_score, ml_confidence, autoencoder_error, mahalanobis_distance, title, summary, model_version, first_seen_at, last_seen_at)
            values ('f11', 's1', 'user', 'u1', 'container_runtime_escape', 'high', 80, 0.85, 0.9, 'Infinity'::double precision, 'T', 'S', 'v2', ${t1}, ${t2})`,
          owner`insert into behavioral_insights (fingerprint, source, subject_kind, subject_id, pattern_class, severity, anomaly_score, ml_confidence, autoencoder_error, counterfactuals, title, summary, model_version, first_seen_at, last_seen_at)
            values ('f12', 's1', 'user', 'u1', 'waf_evasion_origin_probe', 'high', 80, 0.85, 0.9, '{}'::jsonb, 'T', 'S', 'v2', ${t1}, ${t2})`,
        ]) {
          await expect(badWrite).rejects.toMatchObject({ code: '23514' });
        }

        // Verify expected indexes exist on all three tables.
        const indexes = await owner<{ indexname: string }[]>`
          select indexname from pg_indexes
          where schemaname = 'public'
            and tablename in ('behavioral_profiles', 'behavioral_campaigns', 'behavioral_insights')
            and indexname like 'behavioral_%_idx'
          order by indexname`;
        expect(indexes.map((r) => r.indexname)).toEqual([
          'behavioral_campaigns_status_sev_idx',
          'behavioral_insights_campaign_idx',
          'behavioral_insights_case_idx',
          'behavioral_insights_status_score_idx',
          'behavioral_insights_subject_idx',
          'behavioral_profiles_class_score_idx',
          'behavioral_profiles_score_idx',
        ]);

        // Least-privilege grants: panoptes_app has SELECT, INSERT, UPDATE (NO DELETE/TRUNCATE);
        // panoptes_scanner has zero privileges across all three behavioral tables.
        for (const table of [
          'public.behavioral_profiles',
          'public.behavioral_campaigns',
          'public.behavioral_insights',
        ]) {
          expect(
            await owner`
              select
                has_table_privilege('panoptes_app', ${table}, 'SELECT') as app_sel,
                has_table_privilege('panoptes_app', ${table}, 'INSERT') as app_ins,
                has_table_privilege('panoptes_app', ${table}, 'UPDATE') as app_upd,
                has_table_privilege('panoptes_app', ${table}, 'DELETE') as app_del,
                has_table_privilege('panoptes_app', ${table}, 'TRUNCATE') as app_trunc,
                has_table_privilege('panoptes_scanner', ${table}, 'SELECT') as sc_sel,
                has_table_privilege('panoptes_scanner', ${table}, 'INSERT') as sc_ins,
                has_table_privilege('panoptes_scanner', ${table}, 'UPDATE') as sc_upd,
                has_table_privilege('panoptes_scanner', ${table}, 'DELETE') as sc_del,
                has_table_privilege('panoptes_scanner', ${table}, 'TRUNCATE') as sc_trunc`,
            table
          ).toEqual([
            {
              app_sel: true,
              app_ins: true,
              app_upd: true,
              app_del: false,
              app_trunc: false,
              sc_sel: false,
              sc_ins: false,
              sc_upd: false,
              sc_del: false,
              sc_trunc: false,
            },
          ]);
        }
      });
    }));

  it('upgrades to 0088_waf_mitigations_and_remediation_followups atomically with TTL/retirement/verification checks and least-privilege grants', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0088_waf_mitigations_and_remediation_followups.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0088_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);
        expect(
          await owner`
            select
              to_regclass('public.finding_mitigations') as mitigations,
              to_regclass('public.remediation_followups') as followups`
        ).toEqual([{ mitigations: null, followups: null }]);

        // Atomic rollback test: a broken migration after 0088 rolls back 0088 completely.
        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0089_rollback_test.sql');
        await writeFile(bad, 'select 1/0;');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0089_rollback_test.sql');
        expect(
          await owner`
            select
              to_regclass('public.finding_mitigations') as mitigations,
              to_regclass('public.remediation_followups') as followups`
        ).toEqual([{ mitigations: null, followups: null }]);
        await rm(bad);

        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        const [admin] = await owner<{ id: string }[]>`
          insert into accounts (role, email, display_name)
          values ('admin', 'waf-admin@example.test', 'WAF Admin')
          returning id`;
        const [asset] = await owner<{ id: string }[]>`
          insert into assets (kind, key, name)
          values ('repo', 'repo:demo/api-service', 'demo/api-service')
          returning id`;
        const [finding] = await owner<{ id: string }[]>`
          insert into findings (asset_id, fingerprint, source, rule_id, severity, title)
          values (${asset!.id}, 'fp-sqli-0088', 'scanner', 'opengrep:sql-injection', 'critical', 'SQL injection on /api/v1/orders')
          returning id`;
        const [caseRow] = await owner<{ id: string }[]>`
          insert into cases (title, severity, written_by_kind)
          values ('Order endpoint exposure', 'critical', 'system')
          returning id`;

        const createdAt = new Date('2026-03-01T00:00:00.000Z');
        const validExpiry7d = new Date(createdAt.getTime() + 7 * 86_400_000);
        const validExpiry90d = new Date(createdAt.getTime() + 90 * 86_400_000);
        const invalidExpiryOver90d = new Date(createdAt.getTime() + 90 * 86_400_000 + 1_000);

        // Valid temporary WAF mitigation (up to exact 90d = 2160h ceiling, including across DST).
        const [mitigation] = await owner<{ id: string }[]>`
          insert into finding_mitigations (
            finding_id, case_id, mitigation_kind, provider, rule_name, rule_expression,
            rule_mode, target_scope, false_positive_risk, coverage_gaps, rollout_notes,
            deployed_reference, deployed_at, expires_at, created_by_kind, created_by_id,
            created_at, updated_at
          )
          values (
            ${finding!.id}, ${caseRow!.id}, 'waf_rule', 'cloudflare',
            'Block SQLi payload on /api/v1/orders',
            '(http.request.uri.path eq "/api/v1/orders" and http.request.uri.query contains "UNION SELECT")',
            'audit_only', '/api/v1/orders', 'low',
            '["Does not block encoded JSON body variants"]'::jsonb,
            'Start in log mode for 24h before enforcing.',
            'cf-ruleset:northwind-edge:rule-42', ${createdAt}, ${validExpiry7d},
            'account', ${admin!.id}, ${createdAt}, ${createdAt}
          )
          returning id`;
        expect(mitigation?.id).toBeTruthy();

        // Exact 90-day boundary (2160 hours) is allowed.
        const [boundaryMit] = await owner<{ id: string }[]>`
          insert into finding_mitigations (
            finding_id, mitigation_kind, provider, rule_name, rule_expression,
            target_scope, false_positive_risk, expires_at, created_by_kind, created_at
          )
          values (
            ${finding!.id}, 'rate_limit', 'nginx', 'Rate limit login',
            'limit_req zone=login burst=10 nodelay;', '/auth/login', 'medium',
            ${validExpiry90d}, 'system', ${createdAt}
          )
          returning id`;
        expect(boundaryMit?.id).toBeTruthy();

        // Retiring with both retired_at and retirement_reason succeeds.
        await owner`
          update finding_mitigations
          set rule_mode = 'retired',
              retired_at = ${validExpiry7d},
              retirement_reason = 'Parameterized SQL fix verified in production.'
          where id = ${boundaryMit!.id}`;

        // Paired root-cause remediation follow-up succeeds and transitions to verified_fixed.
        const [followup] = await owner<{ id: string }[]>`
          insert into remediation_followups (
            finding_id, mitigation_id, title, root_cause_summary, fix_plan,
            verification_criteria, remediation_kind, status, priority,
            owner_account_id, due_at, tracking_ref, waf_cleanup_required,
            created_by_kind, created_by_id
          )
          values (
            ${finding!.id}, ${mitigation!.id},
            'Replace concatenated SQL in order search with parameterized query',
            'Raw string interpolation in /api/v1/orders allows SQL injection.',
            'Use bound query parameters and add regression test coverage.',
            'Scanner opengrep:sql-injection reports zero matches on main.',
            'code_fix', 'in_progress', 'p0_immediate',
            ${admin!.id}, ${validExpiry7d}, 'https://github.com/demo/api-service/pull/42', true,
            'account', ${admin!.id}
          )
          returning id`;
        expect(followup?.id).toBeTruthy();

        await owner`
          update remediation_followups
          set status = 'verified_fixed',
              verification_evidence = '{"commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'::jsonb,
              completed_at = ${validExpiry7d},
              verified_at = ${validExpiry7d},
              verified_by_account_id = ${admin!.id}
          where id = ${followup!.id}`;

        // CHECK constraints reject TTL <= 0, TTL > 90 days, retiring without metadata,
        // verified_fixed without verified_at, invalid enums, control characters, and malformed JSONB.
        for (const badWrite of [
          owner`insert into finding_mitigations (finding_id, mitigation_kind, provider, rule_name, rule_expression, target_scope, false_positive_risk, expires_at, created_by_kind, created_at)
            values (${finding!.id}, 'waf_rule', 'cloudflare', 'Expired', 'expr', '/a', 'low', ${createdAt}, 'system', ${createdAt})`,
          owner`insert into finding_mitigations (finding_id, mitigation_kind, provider, rule_name, rule_expression, target_scope, false_positive_risk, expires_at, created_by_kind, created_at)
            values (${finding!.id}, 'waf_rule', 'cloudflare', 'Over 90d', 'expr', '/a', 'low', ${invalidExpiryOver90d}, 'system', ${createdAt})`,
          owner`update finding_mitigations set rule_mode = 'retired', retired_at = now(), retirement_reason = null where id = ${mitigation!.id}`,
          owner`update finding_mitigations set rule_mode = 'retired', retired_at = null, retirement_reason = 'Done' where id = ${mitigation!.id}`,
          owner`insert into finding_mitigations (finding_id, mitigation_kind, provider, rule_name, rule_expression, target_scope, false_positive_risk, expires_at, created_by_kind, created_at)
            values (${finding!.id}, 'permanent_patch', 'cloudflare', 'Bad kind', 'expr', '/a', 'low', ${validExpiry7d}, 'system', ${createdAt})`,
          owner`insert into finding_mitigations (finding_id, mitigation_kind, provider, rule_name, rule_expression, target_scope, false_positive_risk, expires_at, created_by_kind, created_at)
            values (${finding!.id}, 'waf_rule', 'unknown_waf', 'Bad provider', 'expr', '/a', 'low', ${validExpiry7d}, 'system', ${createdAt})`,
          owner`insert into finding_mitigations (finding_id, mitigation_kind, provider, rule_name, rule_expression, rule_mode, target_scope, false_positive_risk, expires_at, created_by_kind, created_at)
            values (${finding!.id}, 'waf_rule', 'aws_waf', 'Bad mode', 'expr', 'permanent', '/a', 'low', ${validExpiry7d}, 'system', ${createdAt})`,
          owner`insert into finding_mitigations (finding_id, mitigation_kind, provider, rule_name, rule_expression, target_scope, false_positive_risk, coverage_gaps, expires_at, created_by_kind, created_at)
            values (${finding!.id}, 'waf_rule', 'modsecurity', 'Bad gaps', 'expr', '/a', 'low', '{}'::jsonb, ${validExpiry7d}, 'system', ${createdAt})`,
          owner`insert into finding_mitigations (finding_id, mitigation_kind, provider, rule_name, rule_expression, target_scope, false_positive_risk, expires_at, created_by_kind, created_at)
            values (${finding!.id}, 'waf_rule', 'cloud_armor', 'Line\nbreak', 'expr', '/a', 'low', ${validExpiry7d}, 'system', ${createdAt})`,
          owner`insert into remediation_followups (finding_id, title, root_cause_summary, fix_plan, verification_criteria, remediation_kind, status, due_at, created_by_kind)
            values (${finding!.id}, 'Missing verified_at', 'Root', 'Plan', 'Verify', 'code_fix', 'verified_fixed', ${validExpiry7d}, 'system')`,
          owner`insert into remediation_followups (finding_id, title, root_cause_summary, fix_plan, verification_criteria, remediation_kind, due_at, created_by_kind)
            values (${finding!.id}, 'Bad kind', 'Root', 'Plan', 'Verify', 'waf_only', ${validExpiry7d}, 'system')`,
          owner`insert into remediation_followups (finding_id, title, root_cause_summary, fix_plan, verification_criteria, remediation_kind, priority, due_at, created_by_kind)
            values (${finding!.id}, 'Bad priority', 'Root', 'Plan', 'Verify', 'code_fix', 'p9_never', ${validExpiry7d}, 'system')`,
          owner`insert into remediation_followups (finding_id, title, root_cause_summary, fix_plan, verification_criteria, remediation_kind, due_at, verification_evidence, created_by_kind)
            values (${finding!.id}, 'Bad evidence', 'Root', 'Plan', 'Verify', 'code_fix', ${validExpiry7d}, '[]'::jsonb, 'system')`,
          owner`insert into remediation_followups (finding_id, title, root_cause_summary, fix_plan, verification_criteria, remediation_kind, due_at, tracking_ref, created_by_kind)
            values (${finding!.id}, 'Bad ref', 'Root', 'Plan', 'Verify', 'code_fix', ${validExpiry7d}, 'https://example.com/\nref', 'system')`,
        ]) {
          await expect(badWrite).rejects.toMatchObject({ code: '23514' });
        }

        // Verify expected indexes exist on both tables.
        const indexes = await owner<{ indexname: string }[]>`
          select indexname from pg_indexes
          where schemaname = 'public'
            and tablename in ('finding_mitigations', 'remediation_followups')
            and (indexname like 'finding_mitigations_%_idx' or indexname like 'remediation_followups_%_idx')
          order by indexname`;
        expect(indexes.map((r) => r.indexname)).toEqual([
          'finding_mitigations_active_expiry_idx',
          'finding_mitigations_finding_mode_idx',
          'remediation_followups_active_due_idx',
          'remediation_followups_finding_status_idx',
          'remediation_followups_mitigation_idx',
          'remediation_followups_owner_status_idx',
        ]);

        // Least-privilege grants: panoptes_app has SELECT, INSERT, UPDATE (NO DELETE/TRUNCATE);
        // panoptes_scanner has zero privileges on both tables.
        for (const table of ['public.finding_mitigations', 'public.remediation_followups']) {
          expect(
            await owner`
              select
                has_table_privilege('panoptes_app', ${table}, 'SELECT') as app_sel,
                has_table_privilege('panoptes_app', ${table}, 'INSERT') as app_ins,
                has_table_privilege('panoptes_app', ${table}, 'UPDATE') as app_upd,
                has_table_privilege('panoptes_app', ${table}, 'DELETE') as app_del,
                has_table_privilege('panoptes_app', ${table}, 'TRUNCATE') as app_trunc,
                has_table_privilege('panoptes_scanner', ${table}, 'SELECT') as sc_sel,
                has_table_privilege('panoptes_scanner', ${table}, 'INSERT') as sc_ins,
                has_table_privilege('panoptes_scanner', ${table}, 'UPDATE') as sc_upd,
                has_table_privilege('panoptes_scanner', ${table}, 'DELETE') as sc_del,
                has_table_privilege('panoptes_scanner', ${table}, 'TRUNCATE') as sc_trunc`,
            table
          ).toEqual([
            {
              app_sel: true,
              app_ins: true,
              app_upd: true,
              app_del: false,
              app_trunc: false,
              sc_sel: false,
              sc_ins: false,
              sc_upd: false,
              sc_del: false,
              sc_trunc: false,
            },
          ]);
        }
      });
    }));

  it('enforces runtime panoptes_app select/insert/update without delete/truncate on behavioral and mitigation tables', () =>
    withRuntimeTestDb(async (app) => {
      const [asset] = await app<{ id: string }[]>`
        insert into assets (kind, key, name)
        values ('repo', 'repo:northwind/ledger-api', 'northwind/ledger-api')
        returning id`;
      const [finding] = await app<{ id: string }[]>`
        insert into findings (asset_id, fingerprint, source, rule_id, severity, title)
        values (${asset!.id}, 'fp-runtime-0083', 'scanner', 'opengrep:xss', 'high', 'Reflected XSS')
        returning id`;

      const now = new Date('2026-12-22T12:00:00.000Z');
      const expiry = new Date(now.getTime() + 14 * 86_400_000);

      // panoptes_app can INSERT, SELECT, and UPDATE on all 5 new tables.
      const [profile] = await app<{ id: string }[]>`
        insert into behavioral_profiles (
          source, subject_kind, subject_id, window_name, anomaly_score,
          ml_pattern_class, ml_confidence, autoencoder_error, feature_vector,
          model_version, event_count
        )
        values (
          'northwind-api', 'user', 'user:ops@example.com', '7d', 25,
          'benign_routine', 0.96, 0.08, '{}'::jsonb, 'behavioral-v1.0.0', 12
        )
        returning id`;
      await app`update behavioral_profiles set anomaly_score = 30 where id = ${profile!.id}`;

      const [campaign] = await app<{ id: string }[]>`
        insert into behavioral_campaigns (
          campaign_key, source, pattern_class, severity, title, summary,
          confidence, first_seen_at, last_seen_at
        )
        values (
          'camp:runtime:1', 'northwind-api', 'automated_scraping_beaconing', 'medium',
          'Steady API polling', 'Periodic scraping detected.', 0.77, ${now}, ${now}
        )
        returning id`;
      await app`update behavioral_campaigns set status = 'monitoring' where id = ${campaign!.id}`;

      const [insight] = await app<{ id: string }[]>`
        insert into behavioral_insights (
          fingerprint, source, subject_kind, subject_id, pattern_class,
          severity, anomaly_score, ml_confidence, autoencoder_error,
          title, summary, model_version, campaign_id, first_seen_at, last_seen_at
        )
        values (
          'beh:runtime:1', 'northwind-api', 'network', '198.51.100.0/24',
          'automated_scraping_beaconing', 'medium', 64, 0.81, 0.9,
          'Regular cadence probing', 'Uniform 30s request cadence.', 'behavioral-v1.0.0',
          ${campaign!.id}, ${now}, ${now}
        )
        returning id`;
      await app`update behavioral_insights set status = 'acknowledged' where id = ${insight!.id}`;

      const [mit] = await app<{ id: string }[]>`
        insert into finding_mitigations (
          finding_id, mitigation_kind, provider, rule_name, rule_expression,
          target_scope, false_positive_risk, expires_at, created_by_kind, created_at
        )
        values (
          ${finding!.id}, 'waf_rule', 'cloudflare', 'Audit XSS query filter',
          '(http.request.uri.query contains "<script")', '/search', 'low',
          ${expiry}, 'system', ${now}
        )
        returning id`;
      await app`update finding_mitigations set rule_mode = 'audit_only' where id = ${mit!.id}`;

      const [followup] = await app<{ id: string }[]>`
        insert into remediation_followups (
          finding_id, mitigation_id, title, root_cause_summary, fix_plan,
          verification_criteria, remediation_kind, due_at, waf_cleanup_required,
          created_by_kind
        )
        values (
          ${finding!.id}, ${mit!.id}, 'Escape search output in template',
          'Unescaped query echoed into HTML.', 'Use strict context escaping.',
          'Scanner XSS check passes and integration test verifies encoding.',
          'code_fix', ${expiry}, true, 'system'
        )
        returning id`;
      await app`update remediation_followups set status = 'in_progress' where id = ${followup!.id}`;

      // panoptes_app cannot DELETE or TRUNCATE any of the 5 tables.
      for (const table of [
        'behavioral_profiles',
        'behavioral_campaigns',
        'behavioral_insights',
        'finding_mitigations',
        'remediation_followups',
      ]) {
        await expect(
          app`delete from ${app(table)} where false`,
          `${table} delete`
        ).rejects.toMatchObject({
          code: '42501',
        });
        await expect(app`truncate ${app(table)}`, `${table} truncate`).rejects.toMatchObject({
          code: '42501',
        });
      }
    }));

  it('upgrades to 0090_telemetry_default_retention atomically with rollback safety and least-privilege grants', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0090_telemetry_default_retention.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0090_') {
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
          }
        }
        await migrate(owner, dir);

        expect(
          await owner`
            select to_regprocedure('public.prune_default_telemetry_events_batch(timestamptz, integer)') as fn`
        ).toEqual([{ fn: null }]);

        // Atomic rollback test: a broken migration after 0090 rolls back 0090 cleanly.
        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0091_rollback_test.sql');
        await writeFile(bad, 'select 1/0;');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0091_rollback_test.sql');
        expect(
          await owner`
            select to_regprocedure('public.prune_default_telemetry_events_batch(timestamptz, integer)') as fn`
        ).toEqual([{ fn: null }]);
        await rm(bad);

        expect(await migrate(owner, dir)).toEqual([step]);
        expect(await migrate(owner, dir)).toEqual([]);

        const [privs] = await owner`
          select
            has_function_privilege('panoptes_app', 'public.prune_default_telemetry_events_batch(timestamptz, integer)', 'EXECUTE') as app_exec,
            has_function_privilege('panoptes_scanner', 'public.prune_default_telemetry_events_batch(timestamptz, integer)', 'EXECUTE') as sc_exec,
            has_function_privilege('public', 'public.prune_default_telemetry_events_batch(timestamptz, integer)', 'EXECUTE') as pub_exec`;
        expect(privs).toEqual({
          app_exec: true,
          sc_exec: false,
          pub_exec: false,
        });
      });
    }));

  it('starts unanswered reminders only for people who hear about new alerts or cases', () =>
    Promise.all(
      [
        { off: ['alert', 'case_opened'], inbox: false },
        { off: ['alert'], inbox: true },
        { off: [], inbox: true },
      ].map(({ off, inbox }) =>
        withEmptyTestDb((owner) =>
          temporaryDirectory(async (dir) => {
            const step = '0093_detection_notices.sql';
            const copy = async (name: string) =>
              writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
            for (const name of await readdir(MIGRATIONS_DIR))
              if (name.endsWith('.sql') && name < step) await copy(name);
            await migrate(owner, dir);
            await owner`update inbox_topics set inbox = false where kind = any(${off})`;
            await copy(step);
            expect(await migrate(owner, dir)).toEqual([step]);
            expect(
              await owner`select inbox, discord from inbox_topics where kind = 'unanswered'`
            ).toEqual([{ inbox, discord: false }]);
          })
        )
      )
    ));

  it('upgrades to 0094 atomically, enforces forensic checks and cross-case FK, and keeps least privilege', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0094_forensic_holds_and_preservation.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0094_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);

        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0095_rollback_test.sql');
        await writeFile(bad, 'select 1/0;');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0095_rollback_test.sql');
        await rm(bad);

        expect(await migrate(owner, dir)).toEqual([step]);
        const violates = (code: string) => ({ code });

        const [acct] = await owner<{ id: string }[]>`
          insert into accounts (email, display_name, role)
          values ('lead@example.test', 'Lead', 'admin') returning id`;
        const [caseA] = await owner<{ id: string }[]>`
          insert into cases (title, severity, status, written_by_kind)
          values ('Case A', 'high', 'open', 'system') returning id`;
        const [caseB] = await owner<{ id: string }[]>`
          insert into cases (title, severity, status, written_by_kind)
          values ('Case B', 'high', 'open', 'system') returning id`;

        // Requested preservation cannot have retention_expires_at <= created_at, and verified requires verified_by/at.
        await expect(
          owner`
            insert into case_evidence_preservations
              (case_id, source_kind, source_ref, retention_expires_at, status)
            values (${caseA!.id}, 'cdn_logs', 'edge-prod', now() - interval '1 hour', 'requested')`
        ).rejects.toMatchObject(violates('23514'));
        await expect(
          owner`
            insert into case_evidence_preservations
              (case_id, source_kind, source_ref, retention_expires_at, status)
            values (${caseA!.id}, 'cdn_logs', 'edge-prod', now() + interval '1 day', 'verified')`
        ).rejects.toMatchObject(violates('23514'));

        // Asset hold active uniqueness and release consistency.
        await owner`
          insert into case_asset_holds (case_id, resource_uid, hold_kind, reason, placed_by)
          values (${caseA!.id}, 'vm-01', 'no_reboot', 'Preserve memory and disk', ${acct!.id})`;
        await expect(
          owner`
            insert into case_asset_holds (case_id, resource_uid, hold_kind, reason, placed_by)
            values (${caseA!.id}, 'vm-01', 'no_reboot', 'Duplicate active hold', ${acct!.id})`
        ).rejects.toMatchObject(violates('23505'));
        await expect(
          owner`
            insert into case_asset_holds
              (case_id, resource_uid, hold_kind, reason, placed_by, released_at)
            values (${caseA!.id}, 'vm-02', 'no_delete', 'Missing released_by', ${acct!.id}, now())`
        ).rejects.toMatchObject(violates('23514'));

        // Containment step same-case FK and self-dependency check.
        const [stepA] = await owner<{ id: string }[]>`
          insert into case_containment_steps (case_id, step_order, phase, title)
          values (${caseA!.id}, 1, 'preserve_evidence', 'Snapshot host') returning id`;
        await expect(
          owner`
            insert into case_containment_steps
              (case_id, step_order, phase, title, depends_on_step_id)
            values (${caseB!.id}, 1, 'revoke_root_identity', 'Cross-case dependency', ${stepA!.id})`
        ).rejects.toMatchObject(violates('23503'));
        await expect(
          owner`
            update case_containment_steps set depends_on_step_id = id where id = ${stepA!.id}`
        ).rejects.toMatchObject(violates('23514'));

        const privileges = await owner<{ role: string; name: string; held: string }[]>`
          select r.role, t.name, string_agg(p.name, ',' order by p.name) as held
          from (values ('panoptes_app'), ('panoptes_scanner')) r(role)
          cross join (values
            ('case_evidence_preservations'),
            ('case_asset_holds'),
            ('case_containment_steps')
          ) t(name)
          cross join (values ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE'), ('TRUNCATE')) p(name)
          where has_table_privilege(r.role, 'public.' || t.name, p.name)
          group by 1, 2 order by 1, 2`;
        expect([...privileges]).toEqual(
          (
            [
              ['case_asset_holds', 'INSERT,SELECT,UPDATE'],
              ['case_containment_steps', 'INSERT,SELECT,UPDATE'],
              ['case_evidence_preservations', 'INSERT,SELECT,UPDATE'],
            ] as const
          ).map(([name, held]) => ({ role: 'panoptes_app', name, held }))
        );
      });
    }));

  it('upgrades existing mitigations and evidence to 0098 and limits host controls and checks', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const names = (await readdir(MIGRATIONS_DIR))
          .filter((name) => name.endsWith('.sql'))
          .sort();
        const steps = names.filter((name) => /^009[78]_/.test(name));
        expect(steps).toHaveLength(2);
        const copy = async (name: string) =>
          writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        for (const name of names.filter((name) => name < steps[0]!)) await copy(name);
        await migrate(owner, dir);

        const [admin] = await owner<{ id: string }[]>`
          insert into accounts (role, email, display_name)
          values ('admin', 'checks@example.test', 'Check admin') returning id`;
        const [mitigation] = await owner<{ id: string }[]>`
          with asset as (
            insert into assets (kind, key, name) values ('repo', 'repo:demo/api', 'demo/api')
            returning id
          ), finding as (
            insert into findings (asset_id, fingerprint, source, rule_id, severity, title)
            select id, 'fp-0098', 'scanner', 'demo:rule', 'high', 'Demo finding' from asset
            returning id
          )
          insert into finding_mitigations
            (finding_id, mitigation_kind, provider, rule_name, rule_expression, rule_mode,
             target_scope, false_positive_risk, expires_at, created_by_kind)
          select id, 'waf_rule', 'cloudflare', 'Demo rule', 'expr', 'enforcing', '/a', 'low',
                 now() + interval '7 days', 'system' from finding
          returning id`;
        await owner`
          with created as (
            insert into cases (title, severity, written_by_kind)
            values ('Demo case', 'high', 'system') returning id
          )
          insert into case_evidence_preservations
            (case_id, source_kind, source_ref, retention_expires_at)
          select id, 'cdn_logs', 'edge', now() + interval '1 day' from created`;

        for (const step of steps) await copy(step);
        expect(await migrate(owner, dir)).toEqual(steps);
        expect(await migrate(owner, dir)).toEqual([]);
        expect(
          await owner`
            select m.mitigation_kind, m.checked_at, m.checked_by_account_id, m.check_evidence,
                   e.reminded_for
            from finding_mitigations m cross join case_evidence_preservations e`
        ).toEqual([
          {
            mitigation_kind: 'waf_rule',
            checked_at: null,
            checked_by_account_id: null,
            check_evidence: null,
            reminded_for: null,
          },
        ]);

        const set = (values: Record<string, unknown>) =>
          owner`update finding_mitigations set ${owner(values)} where id = ${mitigation!.id}`;
        const now = new Date();
        for (const invalid of [
          { mitigation_kind: 'host_firewall' },
          { mitigation_kind: 'permanent_patch', provider: 'other' },
          { checked_at: now },
          { check_evidence: 'It worked.' },
          { checked_by_account_id: admin!.id },
          { checked_at: now, check_evidence: ' ' },
          { checked_at: now, check_evidence: 'x'.repeat(2001) },
        ])
          await expect(set(invalid)).rejects.toMatchObject({ code: '23514' });
        await set({
          mitigation_kind: 'host_firewall',
          provider: 'other',
          checked_at: now,
          checked_by_account_id: admin!.id,
          check_evidence: 'It worked.',
        });
      });
    }));

  it('upgrades to 0095 atomically, enforces endpoint credential checks, and keeps events append-only', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const step = '0095_endpoint_credential_hygiene.sql';
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0095_')
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, dir);

        await writeFile(join(dir, step), await readFile(join(MIGRATIONS_DIR, step)));
        const bad = join(dir, '0096_rollback_test.sql');
        await writeFile(bad, 'select 1/0;');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0096_rollback_test.sql');
        await rm(bad);

        expect(await migrate(owner, dir)).toEqual([step]);
        const violates = (code: string) => ({ code });

        // Reject reminder_days > due_days and non-HTTPS or whitespace guide_url.
        await expect(
          owner`
            insert into endpoint_credential_policies
              (credential_class, mode, due_days, reminder_days, remediation_summary)
            values ('cloud_sa_key', 'enforce_notify', 5, 10, 'Revoke key')`
        ).rejects.toMatchObject(violates('23514'));
        await expect(
          owner`
            insert into endpoint_credential_policies
              (credential_class, mode, due_days, reminder_days, remediation_summary, guide_url)
            values ('cloud_sa_key', 'enforce_notify', 7, 2, 'Revoke key', 'https://docs.example.com/\nbad')`
        ).rejects.toMatchObject(violates('23514'));

        // Reject duplicate open case on same (machine_key, path_hash) and closed_manual without actor/reason.
        const hash = 'a'.repeat(64);
        await owner`
          insert into endpoint_credential_cases
            (machine_key, credential_class, normalized_path, path_hash, exact_path_hash, status, policy_mode,
             first_seen_at, last_write_at, last_event_at)
          values ('laptop-01', 'ssh_private_key', '~/.ssh/id_ed25519', ${hash}, ${hash}, 'open',
                  'enforce_notify', now(), now(), now())`;
        await expect(
          owner`
            insert into endpoint_credential_cases
              (machine_key, credential_class, normalized_path, path_hash, exact_path_hash, status, policy_mode,
               first_seen_at, last_write_at, last_event_at)
            values ('laptop-01', 'ssh_private_key', '~/.ssh/id_ed25519', ${hash}, ${hash}, 'open',
                    'enforce_notify', now(), now(), now())`
        ).rejects.toMatchObject(violates('23505'));
        await expect(
          owner`
            insert into endpoint_credential_cases
              (machine_key, credential_class, normalized_path, path_hash, exact_path_hash, status, policy_mode,
               first_seen_at, last_write_at, last_event_at, closed_at)
            values ('laptop-02', 'ssh_private_key', '~/.ssh/id_rsa', ${hash}, ${hash}, 'closed_manual',
                    'enforce_notify', now(), now(), now(), now())`
        ).rejects.toMatchObject(violates('23514'));

        // Reject duplicate (source, event_id) on append-only events table.
        await owner`
          insert into endpoint_credential_events
            (source, event_id, event_kind, machine_key, credential_class, normalized_path, path_hash, exact_path_hash, observed_at)
          values ('edr:acme', 'evt-1', 'created', 'laptop-01', 'ssh_private_key', '~/.ssh/id_ed25519', ${hash}, ${hash}, now())`;
        await expect(
          owner`
            insert into endpoint_credential_events
              (source, event_id, event_kind, machine_key, credential_class, normalized_path, path_hash, exact_path_hash, observed_at)
            values ('edr:acme', 'evt-1', 'created', 'laptop-02', 'ssh_private_key', '~/.ssh/id_ed25519', ${hash}, ${hash}, now())`
        ).rejects.toMatchObject(violates('23505'));

        // Least privilege: endpoint_credential_events has INSERT,SELECT only (no UPDATE/DELETE/TRUNCATE); scanner has zero grants.
        const privileges = await owner<{ role: string; name: string; held: string }[]>`
          select r.role, t.name, string_agg(p.name, ',' order by p.name) as held
          from (values ('panoptes_app'), ('panoptes_scanner')) r(role)
          cross join (values
            ('endpoint_credential_policies'),
            ('endpoint_credential_cases'),
            ('endpoint_credential_events')
          ) t(name)
          cross join (values ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE'), ('TRUNCATE')) p(name)
          where has_table_privilege(r.role, 'public.' || t.name, p.name)
          group by 1, 2 order by 1, 2`;
        expect([...privileges]).toEqual(
          (
            [
              ['endpoint_credential_cases', 'INSERT,SELECT,UPDATE'],
              ['endpoint_credential_events', 'INSERT,SELECT'],
              ['endpoint_credential_policies', 'INSERT,SELECT,UPDATE'],
            ] as const
          ).map(([name, held]) => ({ role: 'panoptes_app', name, held }))
        );
      });
    }));

  it('deletes a prerequisite step alone and keeps accounts that forensic records name as the actor', () =>
    withTestDb(async (owner) => {
      const account = async (name: string) => {
        const [row] = await owner<{ id: string }[]>`
          insert into accounts (email, display_name, role)
          values (${name + '@example.test'}, ${name}, 'admin') returning id`;
        return row!.id;
      };
      const [incident] = await owner<{ id: string }[]>`
        insert into cases (title, severity, status, written_by_kind)
        values ('Northwind Ledger', 'high', 'open', 'system') returning id`;
      const caseId = incident!.id;

      // Only the link goes. case_id is part of the same foreign key and is not null.
      const author = await account('author');
      const [first] = await owner<{ id: string }[]>`
        insert into case_containment_steps (case_id, step_order, phase, title, created_by)
        values (${caseId}, 1, 'preserve_evidence', 'Snapshot host', ${author}) returning id`;
      await owner`
        insert into case_containment_steps (case_id, step_order, phase, title, depends_on_step_id, created_by)
        values (${caseId}, 2, 'revoke_root_identity', 'Revoke certificate', ${first!.id}, ${author})`;
      await owner`delete from case_containment_steps where id = ${first!.id}`;
      const steps = () => owner`
        select case_id, step_order, depends_on_step_id, created_by from case_containment_steps`;
      expect([...(await steps())]).toEqual([
        { case_id: caseId, step_order: 2, depends_on_step_id: null, created_by: author },
      ]);

      // Who placed or created a record is optional, so that account can go.
      await owner`
        insert into case_asset_holds (case_id, resource_uid, hold_kind, reason, placed_by)
        values (${caseId}, 'vm-01', 'no_reboot', 'Preserve memory', ${author})`;
      await owner`delete from accounts where id = ${author}`;
      expect((await steps())[0]).toMatchObject({ created_by: null });

      // Who verified, released or completed one is required by a CHECK, so that account stays.
      const verifier = await account('verifier');
      await owner`
        insert into case_evidence_preservations
          (case_id, source_kind, source_ref, retention_expires_at, status, verified_by, verified_at)
        values (${caseId}, 'cdn_logs', 'edge', now() + interval '1 day', 'verified', ${verifier}, now())`;
      const releaser = await account('releaser');
      await owner`
        update case_asset_holds
        set released_by = ${releaser}, released_at = now(), release_reason = 'Evidence exported'`;
      const completer = await account('completer');
      await owner`
        update case_containment_steps
        set status = 'completed', completed_by = ${completer}, completed_at = now()`;
      for (const id of [verifier, releaser, completer])
        await expect(owner`delete from accounts where id = ${id}`).rejects.toMatchObject({
          code: '23503',
        });
    }));

  it('upgrades to 0099, mirrors provider_stale topic settings to log_source_stopped, and checks inbox_health label', () =>
    Promise.all(
      [
        { providerInbox: false, providerDiscord: false },
        { providerInbox: true, providerDiscord: true },
      ].map(({ providerInbox, providerDiscord }) =>
        withEmptyTestDb((owner) =>
          temporaryDirectory(async (dir) => {
            const step = '0099_log_source_notices.sql';
            const copy = async (name: string) =>
              writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
            for (const name of await readdir(MIGRATIONS_DIR))
              if (name.endsWith('.sql') && name < step) await copy(name);
            await migrate(owner, dir);
            await owner`
              update inbox_topics set inbox = ${providerInbox}, discord = ${providerDiscord}
              where kind = 'provider_stale'`;
            await owner`
              insert into alert_sinks (kind, name, enabled, min_severity, topics, target_config)
              values
                ('slack', 'Ops Feed', false, 'high', ${['finding', 'provider_stale']}, '{}'::jsonb),
                ('slack', 'Findings Only', false, 'high', ${['finding']}, '{}'::jsonb)`;
            await copy(step);
            expect(await migrate(owner, dir)).toEqual([step]);
            expect(
              await owner`select inbox, discord from inbox_topics where kind = 'log_source_stopped'`
            ).toEqual([{ inbox: providerInbox, discord: providerDiscord }]);
            const sinks = await owner<{ name: string; topics: string[] }[]>`
              select name, topics from alert_sinks order by name`;
            expect(sinks).toEqual([
              { name: 'Findings Only', topics: ['finding'] },
              { name: 'Ops Feed', topics: ['finding', 'provider_stale', 'log_source_stopped'] },
            ]);
            await expect(
              owner`insert into inbox_health (kind, fingerprint, since_at, label)
                values ('log_source', gen_random_uuid(), now(), '   ')`
            ).rejects.toMatchObject({ code: '23514' });
            await expect(
              owner`insert into inbox_health (kind, fingerprint, since_at, label)
                values ('log_source', gen_random_uuid(), now(), E'bad\nlabel')`
            ).rejects.toMatchObject({ code: '23514' });
          })
        )
      )
    ));

  it('keeps an account that a manually closed endpoint credential case names', () =>
    withTestDb(async (owner) => {
      const [closer] = await owner<{ id: string }[]>`
        insert into accounts (email, display_name, role)
        values ('closer@example.test', 'Closer', 'admin') returning id`;
      await owner`
        insert into endpoint_credential_cases
          (machine_key, credential_class, normalized_path, path_hash, exact_path_hash, status, policy_mode,
           first_seen_at, last_write_at, last_event_at, closed_at, closed_by, close_reason)
        values ('laptop-01', 'netrc', '~/.netrc', ${'a'.repeat(64)}, ${'a'.repeat(64)}, 'closed_manual',
                'report_only', now(), now(), now(), now(), ${closer!.id}, 'Laptop wiped')`;
      await expect(owner`delete from accounts where id = ${closer!.id}`).rejects.toMatchObject({
        code: '23503',
      });
    }));

  it('removes a failed isolated database and preserves the original callback error', async () => {
    let name = '';
    await expect(
      withEmptyTestDb(async (db) => {
        const [row] = await db<{ name: string }[]>`select current_database() as name`;
        name = row?.name ?? '';
        throw new Error('Fixture failed');
      })
    ).rejects.toThrow('Fixture failed');
    expect(name).toMatch(/^desk_test_[0-9a-f]{32}$/);
    const owner = createDb(testDatabaseUrl());
    try {
      expect(await owner`select datname from pg_database where datname=${name}`).toHaveLength(0);
    } finally {
      await owner.end({ timeout: 5 });
    }
  });

  it('limits test connections to explicit loopback PostgreSQL URLs', () => {
    try {
      for (const value of [
        'postgres://example.test/db',
        'https://localhost/db',
        'postgres://localhost/db?host=example.test',
        'postgres://127.0.0.1/db?database=other',
        'postgres://localhost/db?options=other',
        'invalid',
      ]) {
        vi.stubEnv('DATABASE_URL', value);
        expect(() => testDatabaseUrl()).toThrow('local PostgreSQL');
      }
      for (const host of ['localhost', '127.0.0.1', '[::1]']) {
        vi.stubEnv('DATABASE_URL', 'postgresql://' + host + '/test');
        expect(new URL(testDatabaseUrl()).hostname).toBe(host);
      }
    } finally {
      vi.unstubAllEnvs();
    }
  });
});

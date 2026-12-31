import { spawn, spawnSync } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createDb, migrate, prepareDatabase, RUNTIME_ROLE } from '@panoptes/db';
import { expect, it } from 'vitest';
import { parse, stringify } from 'yaml';
import { parseArgs, readDatabaseService, SOURCE_IMAGE, UPGRADE_CHECK } from './db-upgrade.mjs';

const root = resolve(import.meta.dirname, '..');
const script = join(root, 'scripts/db-upgrade.mjs');
const target = 'postgres:19@sha256:' + 'a'.repeat(64);

it('accepts one action and refuses anything else', () => {
  expect(parseArgs([])).toEqual({ action: 'upgrade', composeDir: undefined });
  expect(parseArgs(['--check', '--compose-dir', '/desk'])).toEqual({
    action: 'check',
    composeDir: '/desk',
  });
  expect(parseArgs(['--rollback', '--compose-dir=/desk'])).toEqual({
    action: 'rollback',
    composeDir: '/desk',
  });
  expect(parseArgs(['--help'])).toEqual({ help: true });
  for (const args of [
    ['--check', '--rollback'],
    ['--compose-dir'],
    ['--compose-dir', '--check'],
    ['--compose-dir='],
    ['--force'],
    ['/desk'],
  ]) {
    expect(parseArgs(args)).toEqual({ error: true });
  }
});

it('takes the image and storage from the resolved Compose configuration', () => {
  const config = (db: object) => ({
    services: { db },
    volumes: { database: { name: 'desk_database' } },
  });
  const volume = { type: 'volume', source: 'database', target: '/var/lib/postgresql' };
  expect(readDatabaseService(config({ image: target, volumes: [volume] }))).toEqual({
    image: target,
    type: 'volume',
    source: 'desk_database',
  });
  const bind = { type: 'bind', source: '/srv/desk', target: '/var/lib/postgresql' };
  expect(readDatabaseService(config({ image: target, volumes: [bind] })).source).toBe('/srv/desk');
  expect(() => readDatabaseService(config({ image: SOURCE_IMAGE, volumes: [volume] }))).toThrow(
    'does not select the PostgreSQL 19 image'
  );
  for (const volumes of [
    [],
    [{ ...volume, target: '/var/lib/postgresql/data' }],
    [{ type: 'tmpfs', target: '/var/lib/postgresql' }],
    [{ ...bind, source: '/srv/desk,readonly' }],
  ]) {
    expect(() => readDatabaseService(config({ image: target, volumes }))).toThrow('one volume');
  }
  expect(() => readDatabaseService({ services: {} })).toThrow('no db service');
});

it('prints help and fails without revealing settings when Compose is unavailable', () => {
  const run = (...args: string[]) =>
    spawnSync(process.execPath, [script, ...args], { encoding: 'utf8', env: { PATH: '' } });
  const help = run('--help');
  expect(help.status).toBe(0);
  expect(help.stdout).toContain('db:upgrade');
  expect(run('--force').status).toBe(2);
  const failed = run('--compose-dir', root);
  expect(failed.status).toBe(1);
  expect(failed.stderr).toContain('Compose configuration could not be read');
});

it('uses the same check in the shell installer', async () => {
  const condition = /^if (.+); then /.exec(UPGRADE_CHECK)?.[1];
  expect(condition).toContain('/19/docker/PG_VERSION');
  expect(await readFile(join(root, 'install.sh'), 'utf8')).toContain(`'${condition}'`);
});

// Opt-in because it needs both pinned PostgreSQL images. The project, volume, port and records
// are independent, and the new database service is the one this release ships.
it.runIf(process.env.PANOPTES_TEST_RECOVERY === '1')(
  'moves a PostgreSQL 17 volume to 19, survives an interruption and goes back',
  { timeout: 600_000 },
  async () => {
    const dir = await mkdtemp(join(tmpdir(), 'desk-db-upgrade-'));
    const password = randomBytes(24).toString('hex');
    const runtime = randomBytes(24).toString('hex');
    const file = join(dir, 'compose.yaml');
    const env = {
      ...process.env,
      POSTGRES_PASSWORD: password,
      PANOPTES_DB_NAME: 'sample',
      COMPOSE_FILE: file,
      COMPOSE_PROJECT_NAME: 'dbupgrade' + randomUUID().replaceAll('-', ''),
      COMPOSE_DISABLE_ENV_FILE: '1',
    };
    const run = (program: string, args: string[]) =>
      spawnSync(program, args, { encoding: 'utf8', env, cwd: dir, timeout: 120_000 });
    const compose = (...args: string[]) => run('docker', ['compose', ...args]);
    const upgrade = (...args: string[]) => run(process.execPath, [script, ...args]);

    const shipped = parse(await readFile(join(root, 'compose.yaml'), 'utf8')) as {
      services: { db: Record<string, unknown> };
      volumes: { database: unknown };
    };
    const select = (db: Record<string, unknown>) =>
      writeFile(
        file,
        stringify({
          services: { db: { ...db, pull_policy: 'never', ports: ['127.0.0.1::5432'] } },
          volumes: { database: shipped.volumes.database },
          ...(process.env.PANOPTES_TEST_SUBNET
            ? {
                networks: {
                  default: { ipam: { config: [{ subnet: process.env.PANOPTES_TEST_SUBNET }] } },
                },
              }
            : {}),
        })
      );
    const previous = () =>
      select({
        ...shipped.services.db,
        image: SOURCE_IMAGE,
        volumes: ['database:/var/lib/postgresql/data'],
      });
    const start = () => {
      const up = compose('up', '-d', '--wait', 'db');
      expect(up.status, up.stderr).toBe(0);
      const port = compose('port', 'db', '5432').stdout.trim();
      expect(port).toMatch(/^127\.0\.0\.1:[0-9]+$/);
      return (database: string, app = false) => {
        const url = new URL('postgresql://' + port + '/' + database);
        url.username = app ? RUNTIME_ROLE : 'postgres';
        url.password = app ? runtime : password;
        return createDb(url.href);
      };
    };
    // The shipped service must refuse to run beside files it cannot read.
    const refuses = () => {
      const attempt = compose('run', '--rm', '--no-deps', '-T', 'db');
      expect(attempt.status).not.toBe(0);
      expect(attempt.stdout + attempt.stderr).toContain('there appears to be PostgreSQL data in');
    };

    try {
      await previous();
      let connect = start();
      const note = 'Line one\nLine two\t| ' + String.fromCodePoint(0x1f60a) + ' \\. end';
      const bytes = Buffer.concat([Buffer.from([0, 1, 92, 255]), Buffer.alloc(40, 0x33)]);
      let owner = connect('sample');
      await prepareDatabase(owner, runtime);
      await owner`insert into accounts(email,display_name,role)
        values('owner@example.test',${note},'admin')`;
      await owner`insert into account_passkeys(account_id,credential_id,public_key_spki,algorithm,sign_count,transports,label)
        select id,'upgrade_cred_id_1234',${bytes},-8,3,array['internal'],'Laptop Passkey' from accounts`;
      await owner`insert into api_tokens(owner_account_id,name,token_hash,prefix,scopes,expires_at)
        select id,'Example','placeholder-grant-hash','disabled',array['investigate'],now()+interval '1 day'
        from accounts`;
      await owner`insert into events(source,at,actor_kind,action,outcome,ingest_key)
        select 'sample',now(),'system','read','success','bulk-'||n from generate_series(1,20000) n`;
      await owner`select setval('events_id_seq',50000)`;
      // One telemetry event goes to a daily partition and one to the default partition.
      await owner`select ensure_telemetry_partitions('2026-12-01'::date,2)`;
      await owner`insert into siem_events(observed_at,source_type,source_name,category,action,raw_digest)
        values('2026-12-01T12:00:00Z','syslog','Sample','auth','login',${'a'.repeat(64)}),
          ('2019-01-01T12:00:00Z','syslog','Sample','auth','login',${'b'.repeat(64)})`;
      const telemetry = (db: typeof owner) =>
        db`select tableoid::regclass::text as part,* from siem_events order by id`;
      const recorded = await telemetry(owner);
      expect(new Set(recorded.map((row) => String(row.part))).size).toBe(2);
      await owner`create database desk_recovered_01`;
      const beside = connect('desk_recovered_01');
      await beside`create table kept(name text primary key)`;
      await beside`insert into kept values('Beside')`;
      await beside`grant select on kept to panoptes_app`;
      await beside.end();
      const accounts = await owner`select * from accounts`;
      await owner.end();
      expect(upgrade().stderr).toContain('does not select the PostgreSQL 19 image');

      // Leave the refused service restarting, as an operator who missed this step would.
      await select(shipped.services.db);
      expect(compose('up', '-d', 'db').status).toBe(0);
      refuses();
      expect(upgrade('--check')).toMatchObject({ status: 3 });

      // Losing the copy partway must leave PostgreSQL 17 selected and a second run possible.
      const interrupted = spawn(process.execPath, [script], { env, cwd: dir });
      let output = '';
      interrupted.stdout.setEncoding('utf8');
      interrupted.stdout.on('data', (chunk: string) => {
        if (!output.includes('Copying database') && (output + chunk).includes('Copying database')) {
          const names = run('docker', [
            'ps',
            '--format',
            '{{.Names}}',
            '--filter',
            'volume=' + env.COMPOSE_PROJECT_NAME + '_database',
          ]).stdout;
          const copy = /panoptes-db-upgrade-19-\S+/.exec(names)?.[0];
          if (copy) run('docker', ['kill', copy]);
        }
        output += chunk;
      });
      const status = await new Promise((done) => interrupted.once('close', done));
      expect(output).toContain('Copying database');
      expect(output).not.toContain('PostgreSQL 19 is ready');
      expect(status).toBe(1);
      const left = compose(
        'run',
        '--rm',
        '--no-deps',
        '-T',
        '--entrypoint',
        'ls',
        'db',
        '/var/lib/postgresql/19'
      );
      // Only the empty folder that the refused start made may remain.
      expect(left).toMatchObject({ status: 0, stdout: 'docker\n' });
      refuses();

      const moved = upgrade();
      expect(moved.status, moved.stderr + moved.stdout).toBe(0);
      expect(moved.stdout).toContain('PostgreSQL 19 is ready');
      expect(moved.stdout + moved.stderr).not.toContain(password);
      expect(upgrade().stdout).toContain('already uses PostgreSQL 19');

      connect = start();
      owner = connect('sample');
      const app = connect('sample', true);
      expect(await app`select current_setting('server_version_num')::int/10000 as major`).toEqual([
        { major: 19 },
      ]);
      expect(await owner`select * from accounts`).toEqual(accounts);
      expect(await app`select public_key_spki from account_passkeys`).toEqual([
        { public_key_spki: bytes },
      ]);
      expect(await app`select token_hash from api_tokens`).toHaveLength(1);
      expect(await owner`select count(*)::int as n from events`).toEqual([{ n: 20000 }]);
      expect(await owner`select nextval('events_id_seq')::int as n`).toEqual([{ n: 50001 }]);
      expect(await migrate(owner)).toEqual([]);
      expect(await telemetry(app)).toEqual(recorded);
      await app`insert into siem_events(observed_at,source_type,source_name,category,action,raw_digest)
        values('2026-12-02T12:00:00Z','syslog','Sample','auth','login',${'c'.repeat(64)})`;
      const added = (await telemetry(app)).at(-1);
      expect(added).toMatchObject({ id: '3' });
      expect(recorded.map((row) => String(row.part))).not.toContain(added?.part);
      expect(added?.part).not.toBe('siem_events_default');
      await expect(app`create table forbidden(id int)`).rejects.toThrow();
      const restored = connect('desk_recovered_01', true);
      expect(await restored`select name from kept`).toEqual([{ name: 'Beside' }]);
      await owner`insert into assets(kind,key,name) values('repo','later','After the upgrade')`;
      await Promise.all([owner.end(), app.end(), restored.end()]);

      const back = upgrade('--rollback');
      expect(back.status, back.stderr).toBe(0);
      refuses();
      await previous();
      connect = start();
      owner = connect('sample');
      expect(await owner`select * from accounts`).toEqual(accounts);
      expect(await owner`select name from assets`).toHaveLength(0);
      await owner`insert into assets(kind,key,name) values('repo','back','After the rollback')`;
      await owner.end();

      await select(shipped.services.db);
      const again = upgrade();
      expect(again.status, again.stderr + again.stdout).toBe(0);
      connect = start();
      owner = connect('sample');
      expect(await owner`select name from assets`).toEqual([{ name: 'After the rollback' }]);
      await owner.end();
    } finally {
      compose('down', '-v', '--timeout', '5');
      await rm(dir, { recursive: true, force: true });
    }
  }
);

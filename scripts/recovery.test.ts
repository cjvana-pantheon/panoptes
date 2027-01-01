import { spawnSync } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, open, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { gunzipSync, gzipSync } from 'node:zlib';
import { createDb, migrate, prepareDatabase, RUNTIME_ROLE } from '@panoptes/db';
import { expect, it } from 'vitest';
import { SOURCE_IMAGE } from './db-upgrade.mjs';

async function readFileAndMode(filePath: string): Promise<{ mode: number; data: Buffer }> {
  const handle = await open(filePath, 'r');
  try {
    const info = await handle.stat();
    const data = await handle.readFile();
    return { mode: info.mode, data };
  } finally {
    await handle.close();
  }
}

const root = resolve(import.meta.dirname, '..');
function run(program: string, args: string[], env: NodeJS.ProcessEnv, cwd: string, status = 0) {
  const result = spawnSync(program, args, { encoding: 'utf8', env, cwd, timeout: 60_000 });
  expect(result.status, program + ' ' + args[0] + ' ' + result.stderr).toBe(status);
  return result.stdout.trim();
}

it('prints help and refuses invalid arguments without a database connection', () => {
  const env = { PATH: '' };
  const command = (name: string, args: string[], status: number) =>
    run(process.execPath, ['scripts/' + name + '.mjs', ...args], env, root, status);
  expect(command('backup', ['--help'], 0)).toContain('pnpm backup');
  expect(command('restore', ['--help'], 0)).toContain('pnpm restore');
  command('backup', ['one', 'two'], 2);
  command('backup', ['--unsupported'], 2);
  command('restore', [], 2);
  for (const name of [
    'postgres',
    'template0',
    'template1',
    'pg_data',
    'desk_stage_demo',
    'many words',
    'a'.repeat(64),
  ]) {
    command('restore', ['sample', name], 2);
  }
});

it('never publishes incomplete output if Compose is unavailable', async () => {
  const folder = await mkdtemp(join(tmpdir(), 'desk-recovery-cli-'));
  try {
    const target = join(folder, 'backup.desk.gz');
    run(process.execPath, ['scripts/backup.mjs', target], { PATH: '' }, root, 1);
    expect(await readdir(folder)).toEqual([]);
    run(process.execPath, ['scripts/restore.mjs', target, 'example'], { PATH: '' }, root, 1);
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
});

it.runIf(process.env.PANOPTES_TEST_RECOVERY === '1')(
  'keeps the data volume and isolates ChatGPT storage after changing the database',
  () => {
    const project = 'recovery' + randomUUID().replaceAll('-', '');
    const config = (database: string) => {
      const json = run(
        'docker',
        ['compose', 'config', '--format', 'json'],
        {
          PATH: process.env.PATH,
          HOME: process.env.HOME,
          COMPOSE_PROJECT_NAME: project,
          COMPOSE_FILE: join(root, 'compose.yaml'),
          COMPOSE_DISABLE_ENV_FILE: '1',
          PANOPTES_DB_NAME: database,
          PANOPTES_APP_DB_PASSWORD: randomBytes(24).toString('hex'),
          POSTGRES_PASSWORD: randomBytes(24).toString('hex'),
        },
        root
      );
      const volumes = (JSON.parse(json) as { volumes: Record<string, { name: string }> }).volumes;
      return { plan: volumes.plan?.name, data: volumes.database?.name };
    };
    const original = config('sample');
    const restored = config('recovered');
    expect(original.plan).toBe(project + '-plan-sample');
    expect(restored.plan).toBe(project + '-plan-recovered');
    expect(original.data).toBeTruthy();
    expect(restored.data).toBe(original.data);
  }
);

// Opt-in because this test needs both pinned PostgreSQL images locally. Existing, external and Helm
// databases can still run PostgreSQL 17.
// The project, port, settings, storage and generated records are independent.
it.runIf(process.env.PANOPTES_TEST_RECOVERY === '1').each([19, 17])(
  'backs up and safely restores a disposable Compose project on PostgreSQL %i',
  async (major) => {
    const dir = await mkdtemp(join(tmpdir(), 'desk-recovery-compose-'));
    const password = randomBytes(24).toString('hex');
    const runtime = randomBytes(24).toString('hex');
    const env = {
      ...process.env,
      POSTGRES_PASSWORD: password,
      COMPOSE_FILE: join(dir, 'compose.yaml'),
      COMPOSE_PROJECT_NAME: 'recovery' + randomUUID().replaceAll('-', ''),
      COMPOSE_DISABLE_ENV_FILE: '1',
    };
    const compose = (...args: string[]) => run('docker', ['compose', ...args], env, dir);
    const command = (name: string, args: string[], status = 0) =>
      run(process.execPath, [join(root, 'scripts', name + '.mjs'), ...args], env, dir, status);
    const postgres =
      major === 17
        ? SOURCE_IMAGE
        : (await readFile(join(root, 'compose.yaml'), 'utf8')).match(
            /image: (postgres:19@sha256:[0-9a-f]{64})\s/
          )?.[1];
    if (!postgres) throw new Error('Expected the PostgreSQL image used by the application.');
    const start = async () => {
      await writeFile(
        env.COMPOSE_FILE,
        `services:
  db:
    image: ${postgres}
    pull_policy: never
    tmpfs:
      - ${major === 17 ? '/var/lib/postgresql/data' : '/var/lib/postgresql'}
    environment:
      POSTGRES_USER: postgres
      POSTGRES_DB: sample
      POSTGRES_PASSWORD:
    ports:
      - "127.0.0.1::5432"
    healthcheck:
      test: ["CMD","pg_isready","-h","127.0.0.1","-U","postgres","-d","sample"]
      interval: 1s
      timeout: 3s
      retries: 25
${process.env.PANOPTES_TEST_SUBNET ? `networks:\n  default:\n    ipam:\n      config:\n        - subnet: ${process.env.PANOPTES_TEST_SUBNET}\n` : ''}
`
      );
      compose('up', '-d', '--wait', 'db');
      const port = compose('port', 'db', '5432');
      expect(port).toMatch(/^127\.0\.0\.1:[0-9]+$/);
      return (database: string, app = false) => {
        const url = new URL('postgresql://' + port + '/' + database);
        url.username = app ? RUNTIME_ROLE : 'postgres';
        url.password = app ? runtime : password;
        return createDb(url.href);
      };
    };
    try {
      const connect = await start();
      const owner = connect('sample');
      try {
        await prepareDatabase(owner, runtime);
        await owner`insert into accounts(email,display_name,role)
        values('owner@example.test','Operator','admin')`;
        const recoveryPwHash = 'scrypt$32768$8$1$' + 'a'.repeat(22) + '$' + 'b'.repeat(86);
        const recoverySpki = Buffer.alloc(44, 0x33);
        await owner`insert into account_passwords(account_id,password_hash)
        select id,${recoveryPwHash} from accounts`;
        await owner`insert into account_passkeys(account_id,credential_id,public_key_spki,algorithm,sign_count,transports,label)
        select id,'recovery_cred_id_1234',${recoverySpki},-8,3,array['internal'],'Laptop Passkey' from accounts`;
        await owner`insert into webauthn_challenges(challenge,kind,account_id,expires_at)
        select ${'c'.repeat(43)},'register',id,now()+interval '5 minutes' from accounts`;
        await owner`insert into oidc_settings(singleton,enabled,issuer,client_id,label,allowed_domains,state_cookie_key,updated_by_account_id)
        select true,true,'https://id.northwind.example','placeholder-oidc-client','Northwind SSO',array['northwind.example'],repeat('9',64),id from accounts`;
        await owner`insert into oidc_client_secrets(singleton,ciphertext,secret_masked,secret_fingerprint)
        values(true,${`v1.${'A'.repeat(16)}.${'B'.repeat(22)}.placeholderOidcSecretCiphertext`},'oidc...9999',repeat('8',64))`;
        await owner`insert into api_tokens(owner_account_id,name,token_hash,prefix,scopes,expires_at)
        select id,'Example','placeholder-grant-hash','disabled',array['investigate'],now()+interval '1 day'
        from accounts`;
        await owner`insert into sessions(account_id,token_hash,expires_at)
        select id,'placeholder-session',now()+interval '1 day' from accounts`;
        await owner`insert into signin_links(account_id,token_hash,expires_at)
        select id,'placeholder-signin',now()+interval '1 day' from accounts`;
        await owner`insert into investigator_preferences(account_id,paired_id,enabled)
        select owner_account_id,id,true from api_tokens`;
        await owner`insert into audit_log(actor_kind,capability,outcome,args)
        values('system','investigator.configure','ok','{"input":{"pair":{"hint":"placeholder-pair"}}}')`;
        await owner`insert into assets(kind,key,name) values('repo','example','Example')`;
        await owner`insert into findings(asset_id,source,rule_id,title,fingerprint,severity)
        select id,'scanner','example','Review','item','critical' from assets`;
        await owner`insert into events(source,at,actor_kind,action,outcome,ingest_key)
        values('sample',now(),'system','read','success','old')`;
        await owner`select setval('events_id_seq',250)`;
        await owner`insert into cases(title,written_by_kind,severity,evidence)
        values('Review','system','critical','[{"event_id":1}]')`;
        await owner`insert into detections(key,title,severity,definition,created_by)
        values('example','Example','high','{}','system')`;
        await owner`insert into alerts(detection_id,case_id,severity,event_ids,first_event_at,last_event_at,event_count)
        select d.id,c.id,'high',array[e.id],e.at,e.at,1 from cases c cross join detections d cross join events e`;
        const alerts =
          await owner`select id,case_id,event_ids,first_event_at::text as observed from alerts`;
        await owner`insert into provider_feeds(source,provider,label,configured,created_at,next_attempt_at,lease_id)
        values('provider-github-1122334455667788','github','Example',true,now(),now(),gen_random_uuid()),
          ('provider-dependabot-1122334455667788','dependabot','Store',true,now(),now(),gen_random_uuid())`;
        await owner`update provider_feeds set last_snapshot_at='2026-04-15T08:00:00Z' where provider='dependabot'`;
        await owner`insert into dependabot_alerts
        (source,number,state,package_name,ecosystem,manifest_path,severity,created_at,updated_at,last_seen_at,missing,finding_id)
        select 'provider-dependabot-1122334455667788',7,'open','sample','npm','package.json','critical',now(),now(),now(),true,id from findings`;
        await owner`insert into analysis_items(kind,subject_id,state,claimed_by)
        select 'case',id,'claimed','placeholder-workstation' from cases`;
        await owner`insert into investigator_runs(item_id,case_id,runner_id,evidence_hash,started_at,outcome)
        select a.id,a.subject_id,t.id,'sample',now(),'running' from analysis_items a cross join api_tokens t`;
        const note =
          'First line\nSecond line with punctuation | ' +
          String.fromCodePoint(0x1f60a) +
          ' and a tab\t.' +
          'long record '.repeat(1500);
        await owner`insert into case_notes(case_id,body,author_kind)
        select id,${note},'system' from cases`;
        await owner`insert into intake_reports(digest,repository,workspace,branch,commit_sha,channel,format,count,duplicates,skipped,actor_kind)
          values(repeat('a',64),'fruit/store','apps/web','main',repeat('c',40),'policy','issues',0,0,0,'system')`;
        await owner`insert into services(name,owner_account_id,criticality,sensitivity,changed_by)
          select 'Web shop',id,'high','internal',id from accounts`;
        await owner`insert into service_workspaces(service_id,report_id,repository,workspace,added_by)
          select s.id,r.id,r.repository,r.workspace,s.owner_account_id from services s cross join intake_reports r`;
        await owner`insert into release_policies(repository,workspace,branch,version,active,threshold,baseline_branch,baseline_sha,streams,created_by)
          select r.repository,r.workspace,'release',1,true,'high',r.branch,r.commit_sha,
          jsonb_build_array(jsonb_build_object('format',r.format,'channel',r.channel,'baseline_id',r.id)),a.id
          from intake_reports r cross join accounts a`;
        await owner`insert into release_decisions(policy_id,commit_sha,actor_kind,checked_at,outcome,introduced,existing,omitted,blocked,evidence,items)
          select id,repeat('d',40),'system',now(),'incomplete',0,0,0,0,
          '[{"id":null,"state":"missing","count":0,"skipped":0}]','[]' from release_policies`;
        await owner`insert into case_conclusions(case_id,author_id,signed_at,reviewed_count,assessment,brief)
          select c.id,a.id,now(),(select count(*) from case_transitions),'follow_up','Verify access change'
          from cases c cross join accounts a`;
        await owner`insert into sharing_events(finding_id,actor_account_id,link_id,sequence_no,provider,reference,state,action,at)
          select f.id,a.id,gen_random_uuid(),1,'linear','OPS-5','open','linked',now() from findings f cross join accounts a`;
        await owner`insert into saved_event_views(owner_account_id,name,shared,definition)
          select id,'Hourly',true,'{"kind":"search","window":{"type":"relative","minutes":60},"action":"","actorKind":"","source":"","actorId":"","address":""}' from accounts`;
        await owner`insert into control_changes(framework,control_id,revision,slot,action,actor_id,owner_account_id,at)
          select 'NIST CSF 2.0','ID.AM-02',1,0,'assign',id,id,now() from accounts`;
        await owner`update model_settings set enabled=true,monthly_cap_micros=20000000,
          daily_cap_micros=2000000,revision=2,changed_at=now(),
          changed_by=(select id from accounts)`;
        await owner`insert into model_calls(profile,purpose,router,requested_models,state,
            reserved_micros,cost_micros,cost_source,model_used,actor_kind,reserved_at,finished_at)
          values('triage','job:settled','auto',array['vendor/model'],'settled',900,120,
            'reported','vendor/model','system',now(),now()),
          ('triage','job:open','auto',array['vendor/model'],'reserved',700,null,null,null,
            'system',now(),null)`;
        await owner`insert into repos(name,url,branches,not_shipped_roots,sync_state)
          values('lantern/shop','https://github.com/lantern/shop.git',
            array['main','staging'],array['tools/dev','scripts'],
            '{"main":{"commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","complete":true}}'::jsonb)`;
        await owner`insert into inventory_items(repo_id,branch,commit_sha,ecosystem,kind,package,
            version,source_path,attrs,scope)
          select id,'main',repeat('a',40),'npm','dependency','left-pad','1.3.0',
            'apps/web/package-lock.json','{"direct":true,"importers":["."],"dep_path":". > left-pad"}'::jsonb,'prod'
          from repos`;
        await owner`insert into jobs(kind,state,claimed_by,claimed_at,heartbeat_at)
          values('detections.evaluate','claimed','system/old-worker',now(),now())`;
        await owner`insert into scan_jobs(kind,state,payload,result,claimed_by,claimed_at,heartbeat_at)
          values('inventory.sync','done','{"repo":"lantern/shop","branch":"main"}'::jsonb,
            '{"items":1,"files_skipped":0}'::jsonb,null,null,null),
          ('code.scan','claimed','{"repo":"lantern/shop","branch":"main"}'::jsonb,
            null,'system/old-scanner',now(),now())`;
        await owner`insert into deep_audit_runs(repo,branch,mode,budget_micros,state,skill_commit,skill_version)
          values('lantern/shop','main','unit',5000000,'running',repeat('a',40),repeat('b',12))`;
        await owner`insert into deep_audit_units(run_id,unit_id,files,risk_score,risk_reasons,blob_hash,status)
          select id,'u001','["src/app.ts"]'::jsonb,50,'["auth"]'::jsonb,repeat('c',64),'reviewing'
          from deep_audit_runs`;
        await owner`insert into investigator_runs(item_id,case_id,runner_id,runner_kind,model_call_id,evidence_hash,started_at,finished_at,outcome)
          select a.id,a.subject_id,null,'model_provider',m.id,'sample-model',now(),now(),'draft'
          from analysis_items a cross join model_calls m where m.purpose='job:settled'`;
        await owner`insert into security_searches(account_id,question,state,mode,fallback_reason,plan,explanation,created_at,started_at,finished_at)
          select id,'open findings','done','fallback','switched_off','{}','fallback',now(),now(),now() from accounts`;
        await owner`insert into finding_suppressions(name,repo_name,source,rule_pattern,path_glob,action,reason,expires_at,created_by)
          select 'Fixture noise','panoptes','scanner','gitleaks:*','fixtures/**','suppress_at_scan','Fixture data only',now()+interval '30 days',id from accounts`;
        await owner`insert into deployed_commits(repo_name,environment,commit_sha,provider,deployment_url,deployed_at)
          values('acme/app','production',repeat('e',40),'netlify','https://app.example.com',now())`;
        await owner`insert into desktop_release_feeds(app_key,repo_name,tag_prefix,feed_base_url,manifest_files,last_version,last_status,last_checked_at)
          values
            ('acme-console','acme/app','acme-console-v','https://downloads.example.com/acme-console/latest',array['latest-mac.yml'],'1.4.2','ok',now()),
            ('acme-studio','acme/app','acme-studio-v','https://downloads.example.com/acme-studio/latest',array['latest.yml'],null,'not_run',null)`;
        await owner`insert into desktop_release_checks(feed_id,status,live_version,github_release_tag,diffs,observed)
          select id,'ok','1.4.2','acme-console-v1.4.2','[]'::jsonb,'{"files":3}'::jsonb
          from desktop_release_feeds where app_key='acme-console'`;
        await owner`insert into finding_remediation_briefs(finding_id,evidence_hash,brief,model_call_id,created_by_kind,created_by_id)
          select f.id,repeat('f',64),'{"root_cause":"sample"}'::jsonb,m.id,'account',a.id
          from findings f cross join accounts a cross join model_calls m where m.purpose='job:settled'`;
        const history = await owner`select id from case_transitions order by id`;
        await owner`update inbox_topics set discord=true`;
        await owner`update inbox_runtime set channel='ready',checked_at=now()`;
        await owner`update inbox_notices set delivery='queued'`;
        await owner`update inbox_notices set delivery='posting',attempts=1 where kind='alert'`;
        await owner`insert into inbox_attempts(notice_id,attempt,started_at,result)
        select id,1,now(),'posting' from inbox_notices where delivery='posting'`;
        // Its notice is gone, so one more after the restore means the trigger ran again.
        await owner`insert into edr_detections(fingerprint,rule_id,hostname,severity,title,summary,first_seen_at,last_seen_at)
          values('example','edr:example','api.example.test','critical','Example','Example',now(),now())`;
        await owner`delete from inbox_notices where subject='detection'`;
        const counts = await owner`select (select count(*) from inbox_notices) as notices,
        (select count(*) from report_finding_history) as history`;
        const output = command('backup', []);
        const parent = join(dir, 'backups');
        const [entry] = await readdir(parent);
        if (!entry) throw new Error('Expected backup');
        const file = join(parent, entry);
        expect(output).toContain(file);
        expect((await stat(parent)).mode & 0o777).toBe(0o700);
        const { mode: archiveMode, data: archive } = await readFileAndMode(file);
        expect(archiveMode & 0o777).toBe(0o600);
        const lines = gunzipSync(archive).toString().trimEnd().split('\n');
        const decoded = lines
          .slice(1, -1)
          .map((row) => Buffer.from(row.split('\t')[1] ?? '', 'hex').toString())
          .join('\n');
        expect(decoded.includes('placeholder-')).toBe(false);
        expect(decoded).toContain('First line');
        command('backup', [file], 1);
        expect((await readFileAndMode(file)).data.equals(archive)).toBe(true);
        expect(await readdir(parent)).toEqual([entry]);
        const explicit = join(dir, 'explicit.desk.gz');
        run('pnpm', ['backup', explicit], env, root);
        expect((await stat(explicit)).mode & 0o777).toBe(0o600);
        await owner`create table unknown_record(id int)`;
        command('backup', [join(parent, 'unknown.desk.gz')], 1);
        expect(await readdir(parent)).toEqual([entry]);
        command('restore', [file, 'sample'], 1);
        const bad = join(dir, 'broken.desk.gz');
        await writeFile(bad, archive.subarray(0, -12), { mode: 0o600 });
        command('restore', [bad, 'truncated'], 1);
        const duplicate = lines.find((line) => line.startsWith('accounts\t'));
        if (!duplicate) throw new Error('Expected archived operator');
        lines.splice(1, 0, duplicate);
        await writeFile(bad, gzipSync(lines.join('\n') + '\n'));
        command('restore', [bad, 'duplicate'], 1);
        const header = lines[0];
        if (!header) throw new Error('Expected a format header');
        await writeFile(bad, gzipSync(header + '\nunknown_table\t00\nend-desk-data-v1\n'));
        command('restore', [bad, 'unknown_table'], 1);
        await writeFile(bad, gzipSync(header + '\naccounts\tinvalid\nend-desk-data-v1\n'));
        command('restore', [bad, 'bad_field'], 1);
        await writeFile(bad, gzipSync(header + '\n'));
        command('restore', [bad, 'no_footer'], 1);
        await writeFile(bad, gzipSync(header + '\nend-desk-data-v1\nextra\n'));
        command('restore', [bad, 'extra_rows'], 1);
        await writeFile(bad, gzipSync('different-version\nend-desk-data-v1\n'));
        command('restore', [bad, 'mismatch'], 1);
        expect(
          await owner`select datname from pg_database where datname in ('truncated','duplicate','mismatch','no_footer','bad_field','unknown_table','extra_rows')
        or datname like 'desk_stage_%'`
        ).toHaveLength(0);
        expect(await owner`select id from sessions`).toHaveLength(1);
        expect(await owner`select id from api_tokens where revoked_at is null`).toHaveLength(1);

        run('pnpm', ['restore', explicit, 'recovered'], env, root);
        command('restore', [file, 'recovered'], 1);
        const recovered = connect('recovered');
        const app = connect('recovered', true);
        try {
          expect(await migrate(recovered)).toEqual([]);
          expect(
            await app`select name,workspace from services s join service_workspaces w on s.id=w.service_id`
          ).toEqual([{ name: 'Web shop', workspace: 'apps/web' }]);
          expect(
            await app`select threshold,outcome from release_policies p join release_decisions d on d.policy_id=p.id`
          ).toEqual([{ threshold: 'high', outcome: 'incomplete' }]);
          expect(await app`select brief from case_conclusions`).toEqual([
            { brief: 'Verify access change' },
          ]);
          expect(await app`select reference from sharing_events`).toEqual([{ reference: 'OPS-5' }]);
          expect(await app`select name from saved_event_views where shared`).toEqual([
            { name: 'Hourly' },
          ]);
          expect(await app`select control_id from control_changes`).toEqual([
            { control_id: 'ID.AM-02' },
          ]);
          const transitions = await app`select id from case_transitions order by id`;
          expect(transitions).toEqual(expect.arrayContaining([...history]));
          // Interrupting a running draft adds exactly one new timeline record.
          expect(transitions.length).toBe(history.length + 1);
          expect(await app`select current_user as role`).toEqual([{ role: RUNTIME_ROLE }]);
          expect(await app`select body from case_notes`).toEqual([{ body: note }]);
          expect(
            await app`select (select count(*) from inbox_notices) as notices,
          (select count(*) from report_finding_history) as history`
          ).toEqual(counts);
          expect(await app`select event_id from report_case_events`).toEqual([{ event_id: '1' }]);
          expect(await app`select * from sessions`).toHaveLength(0);
          expect(await app`select * from signin_links`).toHaveLength(0);
          expect(await app`select * from webauthn_challenges`).toHaveLength(0);
          expect(await app`select * from oidc_settings`).toHaveLength(0);
          expect(await app`select * from oidc_client_secrets`).toHaveLength(0);
          expect(await app`select password_hash from account_passwords`).toEqual([
            { password_hash: recoveryPwHash },
          ]);
          const restoredPasskeys = await app<
            {
              credential_id: string;
              public_key_spki: Buffer;
              algorithm: number;
              sign_count: string;
              label: string;
            }[]
          >`select credential_id,public_key_spki,algorithm,sign_count,label from account_passkeys`;
          expect(restoredPasskeys).toHaveLength(1);
          expect(restoredPasskeys[0]?.credential_id).toBe('recovery_cred_id_1234');
          expect(Buffer.from(restoredPasskeys[0]!.public_key_spki).equals(recoverySpki)).toBe(true);
          expect(restoredPasskeys[0]?.algorithm).toBe(-8);
          expect(restoredPasskeys[0]?.sign_count).toBe('3');
          expect(restoredPasskeys[0]?.label).toBe('Laptop Passkey');
          expect(await app`select * from investigator_preferences`).toHaveLength(0);
          expect(await app`select * from security_searches`).toHaveLength(0);
          expect(await app`select name,action from finding_suppressions`).toEqual([
            { name: 'Fixture noise', action: 'suppress_at_scan' },
          ]);
          expect(await app`select repo_name,environment,provider from deployed_commits`).toEqual([
            { repo_name: 'acme/app', environment: 'production', provider: 'netlify' },
          ]);
          expect(
            await app`select app_key,last_version,last_status from desktop_release_feeds order by app_key`
          ).toEqual([
            { app_key: 'acme-console', last_version: '1.4.2', last_status: 'ok' },
            { app_key: 'acme-studio', last_version: null, last_status: 'not_run' },
          ]);
          expect(
            await app`select c.status,c.live_version,f.app_key from desktop_release_checks c
              join desktop_release_feeds f on f.id=c.feed_id`
          ).toEqual([{ status: 'ok', live_version: '1.4.2', app_key: 'acme-console' }]);
          expect(
            await app`select evidence_hash,created_by_kind from finding_remediation_briefs`
          ).toEqual([{ evidence_hash: 'f'.repeat(64), created_by_kind: 'account' }]);
          // Model use comes back off with the default caps. The spend ledger is kept.
          expect(
            await app`select enabled,monthly_cap_micros,daily_cap_micros,revision,changed_by
              from model_settings`
          ).toEqual([
            {
              enabled: false,
              monthly_cap_micros: 100_000_000,
              daily_cap_micros: 10_000_000,
              revision: 1,
              changed_by: null,
            },
          ]);
          expect(
            await app`select purpose,state,cost_micros from model_calls order by purpose`
          ).toEqual([
            { purpose: 'job:open', state: 'reserved', cost_micros: null },
            { purpose: 'job:settled', state: 'settled', cost_micros: 120 },
          ]);
          expect(await app`select name,branches,not_shipped_roots,sync_state from repos`).toEqual([
            {
              name: 'lantern/shop',
              branches: ['main', 'staging'],
              not_shipped_roots: ['tools/dev', 'scripts'],
              sync_state: { main: { commit: 'a'.repeat(40), complete: true } },
            },
          ]);
          expect(
            await app`select branch,ecosystem,package,version,attrs,scope from inventory_items`
          ).toEqual([
            {
              branch: 'main',
              ecosystem: 'npm',
              package: 'left-pad',
              version: '1.3.0',
              attrs: { direct: true, importers: ['.'], dep_path: '. > left-pad' },
              scope: 'prod',
            },
          ]);
          expect(
            await app`select kind,state,claimed_by,claimed_at,heartbeat_at from jobs order by kind`
          ).toEqual([
            {
              kind: 'detections.evaluate',
              state: 'queued',
              claimed_by: null,
              claimed_at: null,
              heartbeat_at: null,
            },
          ]);
          expect(
            await app`select kind,state,payload,result,claimed_by,claimed_at,heartbeat_at
              from scan_jobs order by kind`
          ).toEqual([
            {
              kind: 'code.scan',
              state: 'queued',
              payload: { repo: 'lantern/shop', branch: 'main' },
              result: null,
              claimed_by: null,
              claimed_at: null,
              heartbeat_at: null,
            },
            {
              kind: 'inventory.sync',
              state: 'done',
              payload: { repo: 'lantern/shop', branch: 'main' },
              result: { items: 1, files_skipped: 0 },
              claimed_by: null,
              claimed_at: null,
              heartbeat_at: null,
            },
          ]);
          expect(
            await app`select state,finished_at is not null as finished from deep_audit_runs`
          ).toEqual([{ state: 'failed', finished: true }]);
          expect(await app`select unit_id,status from deep_audit_units`).toEqual([
            { unit_id: 'u001', status: 'failed' },
          ]);
          expect(await app`select revoked_at is not null as revoked from api_tokens`).toEqual([
            { revoked: true },
          ]);
          expect(await app`select state,claimed_by from analysis_items`).toEqual([
            { state: 'queued', claimed_by: null },
          ]);
          expect(
            await app`select runner_kind,outcome,failure,model_call_id is not null as has_call
              from investigator_runs order by runner_kind`
          ).toEqual([
            { runner_kind: 'codex', outcome: 'failed', failure: 'interrupted', has_call: false },
            { runner_kind: 'model_provider', outcome: 'draft', failure: null, has_call: true },
          ]);
          expect(await app`select kind from inbox_topics where discord`).toHaveLength(0);
          expect(await app`select channel,checked_at from inbox_runtime`).toEqual([
            { channel: 'off', checked_at: null },
          ]);
          expect(await app`select kind,delivery from inbox_notices order by kind`).toEqual([
            { kind: 'alert', delivery: 'unknown' },
            { kind: 'case_opened', delivery: 'skipped' },
            { kind: 'finding', delivery: 'skipped' },
          ]);
          expect(await app`select result from inbox_attempts`).toEqual([{ result: 'unknown' }]);
          expect(
            await app`select provider,configured,lease_id from provider_feeds order by provider`
          ).toEqual([
            { provider: 'dependabot', configured: false, lease_id: null },
            { provider: 'github', configured: false, lease_id: null },
          ]);
          expect(
            await app`select a.number,a.state,a.missing,f.title,p.last_snapshot_at from dependabot_alerts a
            join findings f on a.finding_id=f.id join provider_feeds p on p.source=a.source`
          ).toEqual([
            {
              number: 7,
              state: 'open',
              missing: true,
              title: 'Review',
              last_snapshot_at: new Date('2026-04-15T08:00:00Z'),
            },
          ]);
          expect(
            await app`select id,case_id,event_ids,first_event_at::text as observed from alerts`
          ).toEqual(alerts);
          expect(await app`select args from audit_log`).toEqual([{ args: {} }]);
          expect(
            await app`insert into events(ingest_key,source,action,at,actor_kind,outcome)
          values('next','sample','read',now(),'system','success') returning id`
          ).toEqual([{ id: '251' }]);
          await app`update findings set status='fixed',resolved_at=now()`;
          expect(await app`select transition from report_finding_history order by id`).toEqual([
            { transition: 'opened' },
            { transition: 'fixed' },
          ]);
          await expect(app`delete from audit_log where false`).rejects.toMatchObject({
            code: '42501',
          });
          expect(await owner`select status from findings`).toEqual([{ status: 'open' }]);
        } finally {
          await app.end();
          await recovered.end();
        }
      } finally {
        await owner.end();
      }

      // Exercise the other recovery path in an unrelated, empty cluster with
      // no application role and no preinstalled migration ledger.
      compose('down', '--timeout', '3');
      env.COMPOSE_PROJECT_NAME = 'fresh' + randomUUID().replaceAll('-', '');
      const fresh = await start();
      run('pnpm', ['restore', join(dir, 'explicit.desk.gz'), 'recovered'], env, root);
      const imported = fresh('recovered');
      const restricted = fresh('recovered', true);
      try {
        expect(
          await imported`select rolcanlogin from pg_roles where rolname=${RUNTIME_ROLE}`
        ).toEqual([{ rolcanlogin: false }]);
        // Follow the documented local-socket check before enabling application login.
        const guide = await readFile(join(root, 'docs/recovery.md'), 'utf8');
        const check = guide.match(
          /-U postgres -d desk_recovered_01 <<'SQL'\n(begin read only;\nset local role panoptes_app;[\s\S]+?commit;)\nSQL/
        );
        if (!check?.[1]) throw new Error('Missing offline verification instructions');
        expect(
          compose(
            'exec',
            '-T',
            'db',
            'psql',
            '-XqAt',
            '-v',
            'ON_ERROR_STOP=1',
            '-U',
            'postgres',
            '-d',
            'recovered',
            '-c',
            check[1]
          )
        ).toBe('1|1|1|1|0\n0');
        expect(await prepareDatabase(imported, runtime)).toEqual([]);
        expect(await restricted`select title from cases`).toEqual([{ title: 'Review' }]);
        expect(await restricted`select account_id from investigator_preferences`).toEqual([]);
      } finally {
        await restricted.end();
        await imported.end();
      }
    } finally {
      try {
        compose('down', '--timeout', '3');
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    }
  },
  120_000
);

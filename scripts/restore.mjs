// Restore data into a new staging database. A validated, committed import
// can be renamed to the requested name. Existing targets are never overwritten.
import { randomUUID } from 'node:crypto';
import { open } from 'node:fs/promises';
import { createGunzip } from 'node:zlib';
import { database, maxLine, release, sequences, tables } from './backup.mjs';
import { isCommand } from './entrypoint.mjs';

const triggered = [
  'alerts',
  'findings',
  'cases',
  'response_actions',
  'workflow_applications',
  'jobs',
  'hunt_matches',
  'investigator_runs',
  'case_notes',
  'playbook_runs',
  'playbook_tasks',
  'case_conclusions',
  'edr_detections',
];
const usage = 'pnpm restore [--compose-dir <dir>] <input-file> <new-database>';

function start({ steps, ledger }) {
  // Apply only installed, trusted SQL. Do not run functions, SQL or client
  // commands from an archive. Keep foreign keys and data checks enabled.
  return `begin;
    do $$ begin if current_setting('server_version_num')::int/10000 not in (17,19)
      then raise exception 'Expected PostgreSQL 17 or 19'; end if; end $$;
    create table public.schema_migrations(
      name text primary key,sha256 text not null,applied_at timestamptz not null default now());
    ${steps.map((s) => s.sql).join('\n')}
    insert into public.schema_migrations(name,sha256) values ${ledger};
    delete from public.workflow_policy;
    delete from public.inbox_topics;
    delete from public.inbox_runtime;
    delete from public.desktop_release_feeds;
    delete from public.compliance_sla_rules;
    delete from public.ci_gate_policies;
    ${triggered.map((t) => `alter table if exists public.${t} disable trigger user;`).join('\n')}
    create temporary table recovery_data(kind text not null,payload text not null) on commit drop;
    copy recovery_data from stdin;
`;
}

function load(table) {
  if (table === 'api_tokens')
    return `insert into public.api_tokens
    (id,owner_account_id,created_at,name,token_hash,prefix,scopes,expires_at,revoked_at)
    select r.id,r.owner_account_id,r.created_at,'Archived grant','disabled:'||r.id::text,
      'archived',array['investigate'],r.created_at,r.created_at
    from recovery_data t cross join lateral json_to_record(convert_from(decode(t.payload,'hex'),'UTF8')::json)
      as r(id uuid,owner_account_id uuid,created_at timestamptz)
    where t.kind='api_tokens';`;
  return `insert into public.${table}
    select r.* from recovery_data t cross join lateral json_populate_record(null::public.${table},
      convert_from(decode(t.payload,'hex'),'UTF8')::json) as r
    where t.kind='${table}';`;
}

/** Ends whatever was in flight when the archive was made, once its rows are loaded. */
export const settle = `
  update public.investigator_runs
    set outcome='failed',failure='interrupted',failure_category='interrupted',finished_at=now()
    where outcome='running';
  update public.analysis_items set state='queued',claimed_by=null,claimed_at=null,
    heartbeat_at=null,lease_expires_at=null where state='claimed';
  update public.jobs set state='queued',claimed_by=null,claimed_at=null,heartbeat_at=null,
    run_after=now() where state='claimed';
  update public.scan_jobs set state='queued',claimed_by=null,claimed_at=null,heartbeat_at=null,
    run_after=now() where state='claimed';
  update public.deep_audit_runs set state='failed',finished_at=coalesce(finished_at,now())
    where state='running';
  update public.deep_audit_units set status='failed' where status='reviewing';
  -- Red-team model calls cannot continue on a different host. Reconcile each interrupted
  -- run with its shared ledger first: a reserved or settled call remains charged (a reserved
  -- call is settled at its bound), while only a call that never reserved is released. Aggregate
  -- per workflow so multiple interrupted runs cannot overwrite one another's adjustment.
  do $$ begin
    if to_regclass('public.redteam_agent_runs') is not null then
      -- A provider answer can outlive a failed ledger write. Restore its durable billing
      -- metadata before interrupted runs are reconciled, without publishing the draft.
      if exists(select 1 from pg_catalog.pg_attribute
        where attrelid='public.redteam_agent_runs'::regclass
          and attname='pending_settlement' and not attisdropped) then
        perform pg_advisory_xact_lock(hashtextextended('model_calls.spend',0));
        update public.model_calls c
        set state=case when c.state='settled' then 'settled' else r.pending_settlement->>'state' end,
          cost_micros=case when r.pending_settlement->>'state'='settled'
            then coalesce(least((r.pending_settlement->'usage'->>'costMicros')::bigint,2000000000),c.reserved_micros)
            when c.state='settled' then 0
            else null end,
          cost_source=case when c.state='settled' and r.pending_settlement->>'state'<>'settled' then 'reported'
            when r.pending_settlement->>'state'<>'settled' then null
            when r.pending_settlement->'usage'->>'costMicros' is null then 'bound' else 'reported' end,
          model_used=r.pending_settlement->'usage'->>'modelUsed',
          tokens_in=(r.pending_settlement->'usage'->>'tokensIn')::int,
          tokens_out=(r.pending_settlement->'usage'->>'tokensOut')::int,
          tokens_cached=(r.pending_settlement->'usage'->>'tokensCached')::int,
          provider_request_id=r.pending_settlement->'usage'->>'providerRequestId',
          error_class=r.pending_settlement->>'error',finished_at=clock_timestamp()
        from public.redteam_agent_runs r
        where r.state='running' and r.pending_settlement is not null
          and c.id=(r.pending_settlement->>'callId')::uuid
          and c.purpose='redteam:'||r.id::text
          and (c.state='reserved' or (c.state='settled' and c.error_class='abandoned'
            and c.cost_source='bound'
            and (r.pending_settlement->>'state'<>'settled'
              or r.pending_settlement->'usage'->>'costMicros' is not null
              or r.pending_settlement->>'error' in ('cost_over_bound','unexpected_model'))
            and (r.pending_settlement->>'state'<>'settled'
              or coalesce((r.pending_settlement->'usage'->>'costMicros')::bigint,c.reserved_micros)<=c.cost_micros
              or r.pending_settlement->>'error'='cost_over_bound')));
      end if;
      with interrupted as (
        select r.id,r.workflow_id,r.budget_bound_micros,
          (select c.id from public.model_calls c
            where c.purpose='redteam:'||r.id::text
            order by c.reserved_at desc limit 1) as call_id
        from public.redteam_agent_runs r where r.state='running'
      ), call_state as (
        select i.*,c.state as prior_call_state,c.reserved_micros,c.cost_micros
        from interrupted i left join public.model_calls c on c.id=i.call_id
      ), settled as (
        update public.model_calls c set state='settled',cost_micros=c.reserved_micros,
          cost_source='bound',error_class='abandoned',finished_at=now()
        from call_state i where c.id=i.call_id and i.prior_call_state='reserved'
        returning c.id
      ), terminal as (
        update public.redteam_agent_runs r set state='failed',
          billed_micros=case when i.prior_call_state='reserved' then i.reserved_micros
                             when i.prior_call_state='settled' then coalesce(i.cost_micros,i.reserved_micros)
                             else 0 end,
          model_call_id=coalesce(r.model_call_id,i.call_id),
          error='Interrupted model call on restore; the run was not accepted.',
          finished_at=coalesce(r.finished_at,now()),updated_at=now()
        from call_state i where r.id=i.id and r.state='running'
        returning r.id,r.workflow_id,r.budget_bound_micros,
          case when i.prior_call_state='reserved' then i.reserved_micros
               when i.prior_call_state='settled' then coalesce(i.cost_micros,i.reserved_micros)
               else 0 end as charge
      ), totals as (
        select workflow_id,sum(budget_bound_micros) as bounds,sum(charge) as charges
        from terminal group by workflow_id
      )
      update public.redteam_workflows w
      set spent_micros=greatest(0,w.spent_micros-totals.bounds+totals.charges),
        updated_at=now()
      from totals where w.id=totals.workflow_id;
      if exists(select 1 from pg_catalog.pg_attribute
        where attrelid='public.redteam_agent_runs'::regclass
          and attname='pending_settlement' and not attisdropped) then
        update public.redteam_agent_runs set pending_settlement=null
          where state in ('done','failed') and pending_settlement is not null;
      end if;
    end if;
  end $$;
  -- An archive from a release before the fleet inventory has none of its tables.
  do $$ begin
    if to_regclass('public.rescan_requests') is not null then
      update public.rescan_requests set status='failed',completed_at=coalesce(completed_at,now()),
        reason='Interrupted: the installation was restored from a backup.' where status='running';
      update public.provider_feeds set inventory_lease_id=null,inventory_next_at=null,
        inventory_retry_at=null;
    end if;
  end $$;
  update public.provider_feeds set lease_id=null,configured=false;
  update public.activity_sources set configured=false;
  update public.inbox_topics set discord=false;
  update public.inbox_runtime set channel='off',checked_at=null,paused_until=null;
  -- A relay in flight could have delivered before the snapshot. Preserve the
  -- uncertainty and never retry either class of old notices on this host.
  update public.inbox_attempts set result='unknown' where result='posting';
  update public.inbox_notices set delivery=case when delivery='posting' then 'unknown' else 'skipped' end,
    retry_at=null where delivery in ('queued','posting');
  update public.alert_sinks set enabled=false;
  do $$ begin
    if to_regclass('public.ticketing_sync_policies') is not null then
      update public.ticketing_sync_policies set enabled=false,mode='preview',
        approved_config_hash=null,approved_by=null,approved_at=null,
        lease_id=null,lease_expires_at=null,next_run_at=null,
        -- These accounts were the sync's until now, not until the snapshot.
        jira_accounts=coalesce((select jsonb_object_agg(id,now())
          from jsonb_object_keys(jira_accounts) id),'{}');
      -- The ticket may have been created after the snapshot. Never create it again unasked.
      update public.ticketing_sync_links set state='create_unknown' where state='creating';
      -- The next live run then reads each ticket's history for moves made after the snapshot.
      update public.ticketing_sync_links set last_synced_at=null;
    end if;
  end $$;
  update public.alert_sink_deliveries set status='skipped' where status='queued';
`;

function finish(version) {
  const activeTables = version.tables ?? tables;
  const activeSequences = version.sequences ?? sequences;
  return `\\.
    create index recovery_kind on recovery_data(kind);
    analyze recovery_data;
    ${activeTables.map(load).join('\n')}
    set constraints all immediate;
    ${triggered.map((t) => `alter table if exists public.${t} enable trigger user;`).join('\n')}
    -- Older events may already be pruned. Never move an event sequence behind
    -- a saved cursor, even on an otherwise empty table.
    ${activeSequences
      .map(
        (t) => `with high as (
      select greatest((select max(id) from public.${t}),
        (select convert_from(decode(payload,'hex'),'UTF8')::bigint from recovery_data
          where kind='sequence_${t}')) as value
    ) select setval('public.${t}_id_seq',coalesce(value,1),value is not null) from high;`
      )
      .join('\n')}
    ${settle}
    do $$ begin
      if exists(select * from public.sessions) or exists(select * from public.signin_links)
        or exists(select * from public.webauthn_challenges)
        or exists(select * from public.oidc_settings)
        or exists(select * from public.oidc_client_secrets)
        or exists(select * from public.api_tokens where revoked_at is null)
        or exists(select * from public.investigator_preferences)
        or exists(select * from public.model_provider_secrets)
        or exists(select * from public.alert_sink_secrets)
        or (select count(*) from public.workflow_policy)<>1
        or (select count(*) from public.inbox_runtime)<>1 then
        raise exception 'Invalid restored configuration';
      end if;
    end $$;
    commit;
  `;
}

// The archive holds one tab-separated, hex-encoded JSON row per line. Checking
// the alphabet before forwarding bytes also prevents psql metacommands.
async function* restoreRows(source, version) {
  const activeTables = version.tables ?? tables;
  const activeSequences = version.sequences ?? sequences;
  const accepted = new Set([...activeTables, ...activeSequences.map((t) => 'sequence_' + t)]);
  let parts = [];
  let size = 0;
  let first = true;
  let done = false;
  for await (const chunk of source) {
    const rows = [];
    let offset = 0;
    while (offset < chunk.length) {
      const end = chunk.indexOf(10, offset);
      const piece = chunk.subarray(offset, end < 0 ? chunk.length : end);
      size += piece.length;
      if (size > maxLine) throw new Error('Record too large');
      // Join a split record once, even for a large note or evidence document.
      if (end < 0) {
        parts.push(piece);
        break;
      }
      const line = (parts.length ? Buffer.concat([...parts, piece], size) : piece).toString(
        'latin1'
      );
      offset = end + 1;
      parts = [];
      size = 0;
      if (first) {
        if (line !== version.header) throw new Error('Release mismatch');
        first = false;
        yield start(version);
      } else if (done) throw new Error('Extra data');
      else if (line === 'end-desk-data-v1') done = true;
      else {
        const tab = line.indexOf('\t');
        const value = line.slice(tab + 1);
        if (
          tab < 1 ||
          !accepted.has(line.slice(0, tab)) ||
          value.length % 2 !== 0 ||
          !/^[0-9a-f]+$/.test(value)
        ) {
          throw new Error('Invalid row');
        }
        rows.push(line);
      }
    }
    if (rows.length) yield rows.join('\n') + '\n';
  }
  if (!done || size) throw new Error('Incomplete archive');
  // End COPY and commit only after the complete gzip stream passes its checksum.
  yield finish(version);
}

async function restore(file, name, options = {}) {
  const version = await release(options);
  const handle = await open(file, 'r');
  const stage = 'desk_stage_' + randomUUID().replaceAll('-', '');
  let created = false;
  try {
    if (!(await handle.stat()).isFile()) throw new Error('Expected a file');
    await database(
      'postgres',
      `do $$ begin
      if exists(select 1 from pg_database where datname='${name}') then
        raise exception 'Destination exists'; end if; end $$;
      create database "${stage}" template template0;`,
      undefined,
      options
    );
    created = true;
    await database(
      stage,
      [handle.createReadStream(), createGunzip(), (source) => restoreRows(source, version)],
      undefined,
      options
    );
    await database(
      'postgres',
      `alter database "${stage}" rename to "${name}";`,
      undefined,
      options
    );
    created = false;
    console.log('Restored to ' + name + '. Sign in again and reconnect any personal integrations.');
  } finally {
    await handle.close();
    if (created) {
      // This exact generated staging name was created successfully by this run.
      // Never remove a caller-supplied database or terminate active connections.
      try {
        await database('postgres', `drop database "${stage}";`, undefined, options);
      } catch {
        console.error('Check the temporary database ' + stage + '.');
      }
    }
  }
}

function parseRestoreCliArgs(argv) {
  let composeDir = '';
  let migrationsImage = '';
  let help = false;
  const positional = [];
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--help') {
      help = true;
    } else if (token === '--compose-dir') {
      const value = argv[++i];
      if (!value || value.startsWith('-')) return { error: true };
      composeDir = value;
    } else if (token.startsWith('--compose-dir=')) {
      composeDir = token.slice('--compose-dir='.length);
      if (!composeDir) return { error: true };
    } else if (token === '--migrations-image') {
      const value = argv[++i];
      if (!value || value.startsWith('-')) return { error: true };
      migrationsImage = value;
    } else if (token.startsWith('--migrations-image=')) {
      migrationsImage = token.slice('--migrations-image='.length);
      if (!migrationsImage) return { error: true };
    } else if (!token || token.startsWith('-')) {
      return { error: true };
    } else {
      positional.push(token);
    }
  }
  if (help && positional.length === 0) return { help: true };
  if (positional.length !== 2) return { error: true };
  return {
    help: false,
    file: positional[0],
    name: positional[1],
    composeDir: composeDir || undefined,
    migrationsImage: migrationsImage || undefined,
  };
}

if (isCommand(import.meta)) {
  const parsed = parseRestoreCliArgs(process.argv.slice(2));
  if (parsed.help) console.log(usage);
  else if (
    parsed.error ||
    !parsed.file ||
    !parsed.name ||
    !/^[a-z][a-z0-9_]{0,62}$/.test(parsed.name) ||
    /^(pg_|template[01]$|postgres$|desk_stage_)/.test(parsed.name)
  ) {
    console.error('Usage is ' + usage + '. Use a new lowercase database name.');
    process.exitCode = 2;
  } else {
    try {
      await restore(parsed.file, parsed.name, {
        composeDir: parsed.composeDir,
        migrationsImage: parsed.migrationsImage,
      });
    } catch {
      console.error(
        'Restore failed. Use a new database name, a complete backup and the matching release.'
      );
      process.exitCode = 1;
    }
  }
}

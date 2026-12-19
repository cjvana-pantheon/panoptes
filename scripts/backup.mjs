// Public recovery format. The archive contains data only. SQL and identifiers
// always come from this release. A new public table needs an explicit policy here.
import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdir, open, link, unlink, readFile, readdir } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { isCommand } from './entrypoint.mjs';
import { createGzip } from 'node:zlib';

const root = resolve(import.meta.dirname, '..');
const migrations = join(root, 'packages/db/migrations');
// A restored installation starts with model use off and the default caps. An
// administrator states the caps again before turning it on. Encrypted UI provider
// keys are omitted so backups never hold provider credentials. Ephemeral plain-language
// search requests are omitted; the spend ledger and investigation runs are kept.
const omitted = [
  'signin_links',
  'sessions',
  'investigator_preferences',
  'model_settings',
  'model_provider_secrets',
  'alert_sink_secrets',
  'security_searches',
  'schema_migrations',
];

// Parent rows precede their dependents. Self-references load in a single statement.
export const tables = [
  'accounts',
  'api_tokens',
  'audit_log',
  'assets',
  'findings',
  'finding_comments',
  'jobs',
  'events',
  'identities',
  'identity_risk',
  'baselines',
  'address_sources',
  'address_ranges',
  'address_list_entries',
  'detections',
  'detection_versions',
  'cases',
  'case_notes',
  'alerts',
  'analysis_items',
  'response_actions',
  'reference_lists',
  'reference_list_entries',
  'hunts',
  'hunt_matches',
  'workflow_policy',
  'workflow_ticket_meta',
  'workflow_rules',
  'workflow_applications',
  'workflow_exceptions',
  'inbox_topics',
  'inbox_runtime',
  'inbox_notices',
  'inbox_recipients',
  'inbox_attempts',
  'inbox_health',
  'playbook_runs',
  'playbook_tasks',
  'report_finding_history',
  'report_case_events',
  'report_retention_runs',
  'provider_feeds',
  'dependabot_alerts',
  'governance_scope',
  'governance_reviews',
  'intake_reports',
  'intake_entries',
  'model_calls',
  'investigator_runs',
  'release_policies',
  'release_decisions',
  'services',
  'service_workspaces',
  'case_conclusions',
  'case_transitions',
  'sharing_events',
  'saved_event_views',
  'control_changes',
  'repos',
  'inventory_items',
  'scan_jobs',
  'intel_items',
  'intel_signals',
  'eol_cycles',
  'intel_matches',
  'registry_versions',
  'supply_seen',
  'release_notes',
  'image_refs',
  'image_digests',
  'pull_requests',
  'graph_nodes',
  'graph_edges',
  'chains',
  'graph_target_marks',
  'domains',
  'discovered_hosts',
  'discovered_repos',
  'discovery_runs',
  'activity_sources',
  'activity_views',
  'activity_state',
  'deep_audit_runs',
  'deep_audit_units',
  'deep_audit_findings',
  'ciem_snapshots',
  'ciem_access_entries',
  'data_classifications',
  'hosted_baselines',
  'hosted_drift_checks',
  'control_rule_mappings',
  'finding_suppressions',
  'deployed_commits',
  'desktop_release_feeds',
  'desktop_release_checks',
  'finding_remediation_briefs',
  'cloud_accounts',
  'cloud_resources',
  'posture_checks',
  'sbom_snapshots',
  'pqc_crypto_assets',
  'pqc_tls_probes',
  'compliance_sla_rules',
  'compliance_evidence_exports',
  'pentest_engagements',
  'pentest_retests',
  'ctem_risk_scores',
  'threat_model_snapshots',
  'mitre_coverage_snapshots',
  'alert_sinks',
  'alert_sink_deliveries',
];
export const sequences = [
  'audit_log',
  'events',
  'address_ranges',
  'address_list_entries',
  'report_finding_history',
  'governance_reviews',
];

// Do not publish a backup containing a row over the restore limit.
export const maxLine = 128 * 1024 * 1024;
async function* bounded(source) {
  let length = 0;
  for await (const chunk of source) {
    let start = 0;
    while (start < chunk.length) {
      const end = chunk.indexOf(10, start);
      length += (end === -1 ? chunk.length : end) - start;
      if (length > maxLine) throw new Error('Backup row too large');
      if (end === -1) break;
      start = end + 1;
      length = 0;
    }
    yield chunk;
  }
  if (length) throw new Error('Truncated output');
}

const sha = (data) => createHash('sha256').update(data).digest('hex');

export async function release() {
  const names = (await readdir(migrations)).filter((n) => n.endsWith('.sql')).sort();
  if (!names.length || names.some((n) => !/^[0-9]{4}_[a-z0-9_]+\.sql$/.test(n)))
    throw new Error('Migration set invalid');
  const steps = [];
  for (const name of names) {
    const sql = await readFile(join(migrations, name), 'utf8');
    steps.push({ name, sql, digest: sha(sql) });
  }
  const ledger = steps.map((s) => `('${s.name}','${s.digest}')`).join(',');
  return { steps, ledger, header: 'desk-data-v1 ' + sha(ledger) };
}

// Use the running Compose database's own local client and socket. No password,
// data, source settings or caller input is interpolated into a shell program.
export async function database(name, input, output) {
  const args = [
    'compose',
    'exec',
    '-T',
    'db',
    'sh',
    '-ec',
    'exec psql -h /var/run/postgresql -XqAt --no-password -P pager=off -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "${1:-$POSTGRES_DB}"',
    'desk-recovery',
    name,
  ];
  const proc = spawn('docker', args, {
    cwd: root,
    stdio: ['pipe', output ? 'pipe' : 'ignore', 'ignore'],
  });
  const streamsIn = typeof input === 'string' ? [[input]] : input;
  const tasks = [once(proc, 'close'), pipeline(...streamsIn, proc.stdin)];
  if (output) tasks.push(pipeline(proc.stdout, bounded, createGzip(), output));
  const [exit, ...streams] = await Promise.allSettled(tasks);
  if (
    exit.status !== 'fulfilled' ||
    exit.value[0] !== 0 ||
    streams.some((s) => s.status !== 'fulfilled')
  ) {
    throw new Error('Database operation failed');
  }
}

function projection(table) {
  // Preserve only foreign-key identity for past investigator runs. The restore
  // command creates a permanently revoked placeholder for each such reference.
  if (table === 'api_tokens')
    return `select id,owner_account_id,created_at from public.api_tokens t
    where exists(select 1 from public.investigator_runs r where r.runner_id=t.id)`;
  if (table === 'audit_log')
    return `select id,at,capability,actor_id,actor_kind,target_kind,target_id,
    outcome,error_code,case when capability='investigator.configure' then '{}'::jsonb
    when jsonb_typeof(args->'input')='object' then args #- '{input,pair}'
    else args end as args from public.audit_log`;
  if (table === 'analysis_items')
    return `select (jsonb_populate_record(null::public.analysis_items,
    to_jsonb(a)-'claimed_by')).* from public.analysis_items a`;
  return 'select * from public.' + table;
}

function snapshot({ ledger, header }) {
  const expected = [...tables, ...omitted].map((t) => "'" + t + "'").join(',');
  return `begin isolation level repeatable read read only;
    set local timezone='UTC';
    do $$
    begin
      if current_setting('server_version_num')::int/10000<>17 or
         (select count(*) from public.schema_migrations)<> (select count(*) from (values ${ledger}) r) or
         exists(select * from (values ${ledger}) r except select name,sha256 from public.schema_migrations)
         or exists(select tablename from pg_catalog.pg_tables where schemaname='public'
           and tablename not in (${expected}))
      then raise exception 'Use the matching installation and migrations'; end if;
    end $$;
    select '${header}';
    ${tables
      .map(
        (table) => `copy (select '${table}',encode(convert_to(row_to_json(r)::text,'UTF8'),'hex')
      from (${projection(table)}) r) to stdout;`
      )
      .join('\n')}
    ${sequences
      .map(
        (
          table
        ) => `copy (select 'sequence_${table}',encode(convert_to(last_value::text,'UTF8'),'hex')
      from public.${table}_id_seq where is_called) to stdout;`
      )
      .join('\n')}
    commit;
    select 'end-desk-data-v1';
  `;
}

async function backup(destination) {
  const data = snapshot(await release());
  const output = resolve(
    destination ??
      join('backups', 'desk-' + new Date().toISOString().replaceAll(':', '-') + '.desk.gz')
  );
  const parent = dirname(output);
  await mkdir(parent, { recursive: true, mode: 0o700 });
  const temp = join(parent, '.desk-' + randomUUID() + '.part');
  const handle = await open(temp, 'wx', 0o600);
  try {
    await database('', data, handle.createWriteStream({ flush: true }));
    // Publish only after the database and gzip stream both finish. A hard link
    // creates the requested name atomically and fails if it already exists.
    await link(temp, output);
  } finally {
    await handle.close();
    await unlink(temp);
  }
  console.log('Backup saved to ' + output);
}

if (isCommand(import.meta)) {
  const args = process.argv.slice(2);
  if (args.length === 1 && args[0] === '--help') console.log('pnpm backup [output-file]');
  else if (args.length > 1 || (args.length === 1 && (!args[0] || args[0].startsWith('-')))) {
    console.error('Usage is pnpm backup [output-file]');
    process.exitCode = 2;
  } else {
    try {
      await backup(args[0]);
    } catch {
      console.error(
        'Backup failed. Check the running database, matching release and a new writable destination.'
      );
      process.exitCode = 1;
    }
  }
}

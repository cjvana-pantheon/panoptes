// Public recovery format. The archive contains data only. SQL and identifiers
// always come from this release. A new public table needs an explicit policy here.
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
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
export const omitted = [
  'signin_links',
  'sessions',
  'webauthn_challenges',
  'oidc_settings',
  'oidc_client_secrets',
  'investigator_preferences',
  'model_settings',
  'model_provider_secrets',
  'alert_sink_secrets',
  'security_searches',
  'cve_review_marks',
  'cve_review_resources',
  'edr_events',
  'siem_events',
  'schema_migrations',
  'redteam_request_slots',
];

// Parent rows precede their dependents. Self-references load in a single statement.
export const tables = [
  'accounts',
  'account_passwords',
  'account_passkeys',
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
  'control_drills',
  'repos',
  'inventory_items',
  'scan_jobs',
  'scan_engine_runs',
  'repo_retirement_runs',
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
  'redteam_workflows',
  'redteam_scope_rules',
  'redteam_principals',
  'redteam_surfaces',
  'redteam_checks',
  'redteam_evidence',
  'redteam_agent_runs',
  'redteam_findings',
  'redteam_artifacts',
  'ctem_risk_scores',
  'threat_model_snapshots',
  'mitre_coverage_snapshots',
  'alert_sinks',
  'alert_sink_deliveries',
  'vex_statements',
  'ci_gate_policies',
  'architecture_snapshots',
  'license_policies',
  'license_ignore_rules',
  'software_catalog',
  'software_cves',
  'cloud_resource_metadata',
  'cloud_resource_software',
  'workload_bindings',
  'inventory_settings',
  'resource_classification_rules',
  'rollout_profiles',
  'rescan_requests',
  'cve_exploitability_ratings',
  'cve_exploitability_rating_exposures',
  'cve_exploitation_reports',
  'cve_exposed_service_reports',
  'cve_exploitability_analyses',
  'cve_review_state',
  'public_advisory_drafts',
  'advisory_settings',
  'ticketing_sync_policies',
  'ticketing_sync_links',
  'ticketing_sync_items',
  'ticketing_sync_runs',
  'ticketing_sync_run_actions',
  'behavioral_profiles',
  'behavioral_campaigns',
  'behavioral_insights',
  'finding_mitigations',
  'remediation_followups',
  'edr_sensors',
  'edr_detections',
  'siem_rollups_hourly',
  'siem_iocs',
  'siem_correlation_rules',
  'case_evidence_preservations',
  'case_asset_holds',
  'case_containment_steps',
  'endpoint_credential_policies',
  'endpoint_credential_cases',
  'endpoint_credential_events',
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

const MIGRATION_READER_SNIPPET = [
  "import { readdir, readFile } from 'node:fs/promises';",
  "import { join } from 'node:path';",
  "const dir = '/opt/desk/api/migrations';",
  "const names = (await readdir(dir)).filter((n) => n.endsWith('.sql')).sort();",
  'const steps = [];',
  "for (const name of names) steps.push({ name, sql: await readFile(join(dir, name), 'utf8') });",
  'let meta = null;',
  "try { const m = await import('/opt/desk/scripts/backup.mjs'); meta = { tables: m.tables, omitted: m.omitted, sequences: m.sequences }; } catch {}",
  'process.stdout.write(JSON.stringify({ steps, meta }));',
].join(' ');

export function resolveComposeDir(explicitDir, env = process.env, cwd = process.cwd()) {
  if (explicitDir) return resolve(explicitDir);
  if (env.PANOPTES_COMPOSE_DIR) return resolve(env.PANOPTES_COMPOSE_DIR);
  if (
    env.COMPOSE_FILE ||
    existsSync(join(cwd, 'docker-compose.yml')) ||
    existsSync(join(cwd, 'compose.yaml'))
  ) {
    return resolve(cwd);
  }
  return root;
}

export function detectComposeCommand(env = process.env) {
  const override = (env.PANOPTES_COMPOSE_BIN || '').trim();
  if (override === 'podman-compose') {
    return { runtime: 'podman', binary: 'podman-compose', prefix: [] };
  }
  if (override === 'docker' || override === 'podman' || override === 'nerdctl') {
    return { runtime: override, binary: override, prefix: ['compose'] };
  }
  const probe = (bin, args) => {
    const res = spawnSync(bin, args, { env, stdio: 'ignore', timeout: 5_000 });
    return !res.error && res.status === 0;
  };
  if (probe('docker', ['compose', 'version'])) {
    return { runtime: 'docker', binary: 'docker', prefix: ['compose'] };
  }
  if (probe('podman', ['compose', 'version'])) {
    return { runtime: 'podman', binary: 'podman', prefix: ['compose'] };
  }
  if (probe('podman-compose', ['--version'])) {
    return { runtime: 'podman', binary: 'podman-compose', prefix: [] };
  }
  if (probe('nerdctl', ['compose', 'version'])) {
    return { runtime: 'nerdctl', binary: 'nerdctl', prefix: ['compose'] };
  }
  return { runtime: 'docker', binary: 'docker', prefix: ['compose'] };
}

function buildReleaseFromSteps(rawSteps, meta = null) {
  const sorted = [...rawSteps].sort((a, b) => a.name.localeCompare(b.name));
  if (!sorted.length || sorted.some((s) => !/^[0-9]{4}_[a-z0-9_]+\.sql$/.test(s.name))) {
    throw new Error('Migration set invalid');
  }
  const steps = sorted.map((s) => ({ name: s.name, sql: s.sql, digest: sha(s.sql) }));
  const ledger = steps.map((s) => `('${s.name}','${s.digest}')`).join(',');
  const activeTables =
    Array.isArray(meta?.tables) && meta.tables.every((t) => /^[a-z0-9_]+$/.test(t))
      ? meta.tables
      : tables;
  const activeOmitted =
    Array.isArray(meta?.omitted) && meta.omitted.every((t) => /^[a-z0-9_]+$/.test(t))
      ? meta.omitted
      : omitted;
  const activeSequences =
    Array.isArray(meta?.sequences) && meta.sequences.every((t) => /^[a-z0-9_]+$/.test(t))
      ? meta.sequences
      : sequences;
  return {
    steps,
    ledger,
    header: 'desk-data-v1 ' + sha(ledger),
    tables: activeTables,
    omitted: activeOmitted,
    sequences: activeSequences,
  };
}

function readMigrationsViaExec(binary, args, cwd, env = process.env) {
  const res = spawnSync(binary, args, {
    cwd,
    env,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    timeout: 30_000,
  });
  if (res.error || res.status !== 0 || !res.stdout) return null;
  try {
    const parsed = JSON.parse(res.stdout);
    if (!parsed || !Array.isArray(parsed.steps) || parsed.steps.length === 0) return null;
    return parsed;
  } catch {
    return null;
  }
}

export async function release(options = {}) {
  const env = options.env ?? process.env;
  const composeDir = resolveComposeDir(options.composeDir, env);
  const migrationsImage = (options.migrationsImage ?? env.PANOPTES_MIGRATIONS_IMAGE ?? '').trim();
  const cmd = detectComposeCommand(env);

  // 1. Explicit migrations image (used by autoupdate rollback to match pre-update backup schema).
  if (migrationsImage) {
    const fromImage = readMigrationsViaExec(
      cmd.runtime,
      [
        'run',
        '--rm',
        '--entrypoint',
        'node',
        migrationsImage,
        '--input-type=module',
        '-e',
        MIGRATION_READER_SNIPPET,
      ],
      composeDir,
      env
    );
    if (!fromImage) {
      throw new Error(`Unable to read migrations from image ${migrationsImage}`);
    }
    return buildReleaseFromSteps(fromImage.steps, fromImage.meta);
  }

  // 2. Running api container (matches live schema even on install.sh installs and after autoupdates).
  const fromRunningApi = readMigrationsViaExec(
    cmd.binary,
    [
      ...cmd.prefix,
      'exec',
      '-T',
      'api',
      'node',
      '--input-type=module',
      '-e',
      MIGRATION_READER_SNIPPET,
    ],
    composeDir,
    env
  );
  if (fromRunningApi) {
    return buildReleaseFromSteps(fromRunningApi.steps, fromRunningApi.meta);
  }

  // 3. Host filesystem migrations directory (git checkouts, recovery tests, or inside container).
  const localDirs = [
    join(composeDir, 'packages/db/migrations'),
    migrations,
    '/opt/desk/api/migrations',
  ];
  for (const dir of localDirs) {
    if (!existsSync(dir)) continue;
    const names = (await readdir(dir)).filter((n) => n.endsWith('.sql')).sort();
    if (!names.length) continue;
    const steps = [];
    for (const name of names) {
      const sql = await readFile(join(dir, name), 'utf8');
      steps.push({ name, sql });
    }
    return buildReleaseFromSteps(steps);
  }

  // 4. Stopped stack on an install.sh host: read migrations from the configured migrate/desk image.
  const fromMigrateService = readMigrationsViaExec(
    cmd.binary,
    [
      ...cmd.prefix,
      'run',
      '--rm',
      '--no-deps',
      '--entrypoint',
      'node',
      'migrate',
      '--input-type=module',
      '-e',
      MIGRATION_READER_SNIPPET,
    ],
    composeDir,
    env
  );
  if (fromMigrateService) {
    return buildReleaseFromSteps(fromMigrateService.steps, fromMigrateService.meta);
  }

  throw new Error('Migration set invalid');
}

// Use the running Compose database's own local client and socket. No password,
// data, source settings or caller input is interpolated into a shell program.
export async function database(name, input, output, options = {}) {
  const env = options.env ?? process.env;
  const composeDir = resolveComposeDir(options.composeDir, env);
  const cmd = detectComposeCommand(env);
  const args = [
    ...cmd.prefix,
    'exec',
    '-T',
    'db',
    'sh',
    '-ec',
    'exec psql -h /var/run/postgresql -XqAt --no-password -P pager=off -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "${1:-$POSTGRES_DB}"',
    'desk-recovery',
    name,
  ];
  const proc = spawn(cmd.binary, args, {
    cwd: composeDir,
    env,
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

function snapshot({
  ledger,
  header,
  tables: activeTables = tables,
  omitted: activeOmitted = omitted,
  sequences: activeSequences = sequences,
}) {
  const expected = [...activeTables, ...activeOmitted].map((t) => "'" + t + "'").join(',');
  const omittedSql = activeOmitted.map((t) => "'" + t + "'").join(',');
  return `begin isolation level repeatable read read only;
    set local timezone='UTC';
    do $$
    begin
      if current_setting('server_version_num')::int/10000 not in (17,19) or
         (select count(*) from public.schema_migrations)<> (select count(*) from (values ${ledger}) r) or
         exists(select * from (values ${ledger}) r except select name,sha256 from public.schema_migrations)
         or exists(select tablename from pg_catalog.pg_tables where schemaname='public'
           and tablename not in (${expected})
           and not exists(
             select 1 from pg_catalog.pg_inherits inh
             join pg_catalog.pg_class child on child.oid=inh.inhrelid
             join pg_catalog.pg_class parent on parent.oid=inh.inhparent
             join pg_catalog.pg_namespace ns on ns.oid=child.relnamespace
             where ns.nspname='public'
               and child.relname=pg_tables.tablename
               and parent.relname in (${omittedSql})
           ))
      then raise exception 'Use the matching installation and migrations'; end if;
    end $$;
    select '${header}';
    ${activeTables
      .map(
        (table) => `copy (select '${table}',encode(convert_to(row_to_json(r)::text,'UTF8'),'hex')
      from (${projection(table)}) r) to stdout;`
      )
      .join('\n')}
    ${activeSequences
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

async function backup(destination, options = {}) {
  const data = snapshot(await release(options));
  const output = resolve(
    destination ??
      join('backups', 'desk-' + new Date().toISOString().replaceAll(':', '-') + '.desk.gz')
  );
  const parent = dirname(output);
  await mkdir(parent, { recursive: true, mode: 0o700 });
  const temp = join(parent, '.desk-' + randomUUID() + '.part');
  const handle = await open(temp, 'wx', 0o600);
  try {
    await database('', data, handle.createWriteStream({ flush: true }), options);
    // Publish only after the database and gzip stream both finish. A hard link
    // creates the requested name atomically and fails if it already exists.
    await link(temp, output);
  } finally {
    await handle.close();
    await unlink(temp);
  }
  console.log('Backup saved to ' + output);
}

function parseBackupCliArgs(argv) {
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
  if (help) return { help: true };
  if (positional.length > 1) return { error: true };
  return {
    help: false,
    destination: positional[0],
    composeDir: composeDir || undefined,
    migrationsImage: migrationsImage || undefined,
  };
}

if (isCommand(import.meta)) {
  const parsed = parseBackupCliArgs(process.argv.slice(2));
  if (parsed.help) console.log('pnpm backup [--compose-dir <dir>] [output-file]');
  else if (parsed.error) {
    console.error('Usage is pnpm backup [--compose-dir <dir>] [output-file]');
    process.exitCode = 2;
  } else {
    try {
      await backup(parsed.destination, {
        composeDir: parsed.composeDir,
        migrationsImage: parsed.migrationsImage,
      });
    } catch {
      console.error(
        'Backup failed. Check the running database, matching release and a new writable destination.'
      );
      process.exitCode = 1;
    }
  }
}

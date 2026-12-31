// Moves a Compose installation's data from PostgreSQL 17 to PostgreSQL 19.
// The new cluster is built in a staging folder on the same volume and only renamed into place
// after its content matches the original. The PostgreSQL 17 files stay where they are.
// Zero external dependencies; uses Node.js 24 built-ins only.
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { detectComposeCommand, resolveComposeDir } from './backup.mjs';
import { isCommand } from './entrypoint.mjs';

// The release that existing volumes were created with. It has to stay available to read them.
export const SOURCE_IMAGE =
  'postgres:17@sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9';
const TARGET_IMAGE_RE = /^postgres:19@sha256:[0-9a-f]{64}$/;
const DATA_ROOT = '/var/lib/postgresql';
// Run in the db service. It prints this word when PostgreSQL 19 would refuse to start.
export const UPGRADE_NEEDED = 'database-upgrade-needed';
export const UPGRADE_CHECK = `if [ -s ${DATA_ROOT}/PG_VERSION ] && [ ! -s ${DATA_ROOT}/19/docker/PG_VERSION ]; then echo ${UPGRADE_NEEDED}; fi`;
const LABEL = 'io.eventools.panoptes.db-upgrade';
const usage = 'pnpm db:upgrade [--compose-dir <dir>] [--check | --rollback]';

export class UpgradeError extends Error {}

export function parseArgs(argv) {
  const options = { action: 'upgrade', composeDir: undefined };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--help') return { help: true };
    if (token === '--check' || token === '--rollback') {
      if (options.action !== 'upgrade') return { error: true };
      options.action = token.slice(2);
    } else if (token === '--compose-dir') {
      const value = argv[++i];
      if (!value || value.startsWith('-')) return { error: true };
      options.composeDir = value;
    } else if (token.startsWith('--compose-dir=')) {
      options.composeDir = token.slice('--compose-dir='.length);
      if (!options.composeDir) return { error: true };
    } else return { error: true };
  }
  return options;
}

// Reads the image and storage from the resolved Compose model, so overlays and project names apply.
export function readDatabaseService(config) {
  const db = config?.services?.db;
  if (!db) throw new UpgradeError('This Compose project has no db service.');
  if (!TARGET_IMAGE_RE.test(db.image ?? '')) {
    throw new UpgradeError(
      'The Compose file does not select the PostgreSQL 19 image. Switch to the new release first.'
    );
  }
  const mount = (db.volumes ?? []).find((v) => v.target === DATA_ROOT);
  const source = mount?.type === 'volume' ? config.volumes?.[mount.source]?.name : mount?.source;
  if (!source || !['volume', 'bind'].includes(mount.type) || /[,\n]/.test(source)) {
    throw new UpgradeError('The db service needs one volume mounted at ' + DATA_ROOT + '.');
  }
  return { image: db.image, type: mount.type, source };
}

const STATE = `
if [ -s ${DATA_ROOT}/19/docker/PG_VERSION ]; then new=19; else new=none; fi
if [ -s ${DATA_ROOT}/PG_VERSION ]; then old=$(cat ${DATA_ROOT}/PG_VERSION); else old=none; fi
echo "$old $new"`;

const ROLLBACK = `
cd ${DATA_ROOT}
[ "$(cat PG_VERSION)" = 17 ] && [ -s 19/docker/PG_VERSION ]
kept="19/rolled-back-$(date -u +%Y%m%dT%H%M%SZ)"
[ ! -e "$kept" ]
mv 19/docker "$kept"
sync
echo "$kept"`;

// PostgreSQL 17 listens only on the loopback of a container that has no network.
const SOURCE = `
printf 'local all all trust\\nhost all all 127.0.0.1/32 trust\\n' > /tmp/upgrade-hba.conf
exec postgres -D ${DATA_ROOT}/data -c hba_file=/tmp/upgrade-hba.conf -c listen_addresses=127.0.0.1 \\
  -c port=5432 -c unix_socket_directories=/tmp`;

// Order-independent content hash of every table, plus sequences, objects and role settings.
// Extensions are compared by name because each PostgreSQL release ships its own function bodies.
const FINGERPRINT = `
\\set QUIET on
set timezone='UTC';
set max_parallel_workers_per_gather=0;
select format('select %L,count(*),coalesce(sum((''x''||substr(md5((upgrade_row.*)::text),1,16))::bit(64)::bigint::numeric),0) from only %I.%I upgrade_row',
  n.nspname||'.'||c.relname,n.nspname,c.relname)
from pg_class c join pg_namespace n on n.oid=c.relnamespace
where c.relkind='r' and n.nspname!~'^(pg_|information_schema$)' order by n.nspname,c.relname
\\gexec
select 'sequence',schemaname,sequencename,last_value from pg_sequences order by 2,3;
select 'relation',n.nspname,c.relname,c.relkind,c.relrowsecurity,c.relforcerowsecurity,
  pg_get_userbyid(c.relowner),(select string_agg(a::text,',' order by a::text) from
  unnest(coalesce(c.relacl,acldefault((case c.relkind when 'S' then 's' else 'r' end)::"char",c.relowner))) a)
from pg_class c join pg_namespace n on n.oid=c.relnamespace
where n.nspname!~'^(pg_|information_schema$)' order by 2,3;
select 'constraint',conrelid::regclass::text,conname,contype,convalidated from pg_constraint
where connamespace::regnamespace::text!~'^(pg_|information_schema$)' and contype<>'n' order by 2,3;
select 'trigger',tgrelid::regclass::text,tgname,tgenabled from pg_trigger where not tgisinternal order by 2,3;
select 'function',oid::regprocedure::text,md5(prosrc),prosecdef,pg_get_userbyid(proowner),
  (select string_agg(a::text,',' order by a::text) from unnest(coalesce(proacl,acldefault('f',proowner))) a)
from pg_proc
where pronamespace::regnamespace::text!~'^(pg_|information_schema$)' and not exists(select 1 from pg_depend
  where classid='pg_proc'::regclass and objid=pg_proc.oid and deptype='e') order by 2;
select 'extension',extname,extnamespace::regnamespace::text from pg_extension order by 2;
select 'schema',nspname,pg_get_userbyid(nspowner),
  (select string_agg(a::text,',' order by a::text) from unnest(coalesce(nspacl,acldefault('n',nspowner))) a)
from pg_namespace where nspname!~'^(pg_|information_schema$)' order by 2;
select 'database',datname,pg_get_userbyid(datdba),pg_encoding_to_char(encoding),datcollate,datctype,datconnlimit,
  (select string_agg(a::text,',' order by a::text) from unnest(coalesce(datacl,acldefault('d',datdba))) a)
from pg_database where datname=current_database();
select 'invalid index',indexrelid::regclass::text from pg_index where not indisvalid order by 2;
select 'setting',coalesce(r.rolname,''),coalesce(d.datname,''),s.setconfig::text
from pg_db_role_setting s left join pg_roles r on r.oid=s.setrole left join pg_database d on d.oid=s.setdatabase
order by 2,3;
select 'role',rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolbypassrls,
  rolconnlimit,md5(coalesce(rolpassword,'')),rolvaliduntil from pg_authid where rolname!~'^pg_' order by 2;
select 'member',pg_get_userbyid(roleid),pg_get_userbyid(member),admin_option from pg_auth_members
where pg_get_userbyid(member)!~'^pg_' order by 2,3;
`;

// Errors are reduced to their SQLSTATE because server messages can quote stored values.
const UPGRADE = `
set -o pipefail
umask 077
root=${DATA_ROOT}
stage="$root/19/upgrade"
say() { printf '%s\\n' "$*"; }
stop() { say "error: $*"; exit 1; }
[ "$(cat "$root/PG_VERSION")" = 17 ] || stop 'Expected PostgreSQL 17 files on this volume.'
[ ! -e "$root/19/docker/PG_VERSION" ] || stop 'PostgreSQL 19 files already exist on this volume.'
# The copy also writes up to 1 GiB of transaction log. A full volume would stop PostgreSQL 17 too.
need=$(($(du -sk --exclude="$root/19" "$root" | cut -f1) + 1048576))
rm -rf "$stage"
free=$(df -Pk "$root" | awk 'NR==2{print $4}')
[ "$free" -gt "$need" ] || stop "Not enough free space: \${need} KiB needed, \${free} KiB free."

old=(-h 127.0.0.1 -p 5432 -U postgres)
new=(-h /tmp -p 5419 -U postgres)
strict=(-X -q -v ON_ERROR_STOP=1 -v VERBOSITY=sqlstate)
for _ in $(seq 1 600); do pg_isready -q "\${old[@]}" -d postgres && break; sleep 0.5; done
psql "\${old[@]}" "\${strict[@]}" -d postgres -Atc 'select 1' >/dev/null || stop 'PostgreSQL 17 did not start.'

say 'Creating the PostgreSQL 19 cluster...'
export PGDATA="$stage" POSTGRES_PASSWORD="$(head -c 24 /dev/urandom | base64)"
# The image's own setup functions keep this cluster identical to a fresh installation.
set +u
source /usr/local/bin/docker-entrypoint.sh
docker_setup_env
docker_create_db_directories
docker_init_database_dir >/tmp/initdb.log 2>&1 || stop 'PostgreSQL 19 could not be initialized.'
pg_setup_hba_conf postgres
set -u
unset POSTGRES_PASSWORD PGPASSWORD
# Nothing reads the staging folder until it is complete, so it is flushed once at the end.
fast='-c fsync=off -c synchronous_commit=off -c full_page_writes=off -c max_wal_size=512MB'
trap 'pg_ctl -D "$stage" -m immediate stop >/dev/null 2>&1 || true' EXIT
pg_ctl -D "$stage" -s -w -t 300 -l /tmp/server.log \\
  -o "-c listen_addresses='' -c port=5419 -c unix_socket_directories=/tmp $fast" start || stop 'PostgreSQL 19 did not start.'

say 'Copying roles...'
# initdb already made the owner role. The remaining statements restore its password and settings.
pg_dumpall "\${old[@]}" --globals-only >/tmp/globals.sql || stop 'Roles could not be read.'
[ "$(grep -cx 'CREATE ROLE postgres;' /tmp/globals.sql)" = 1 ] || stop 'Unexpected owner role.'
sed -i '/^CREATE ROLE postgres;$/d' /tmp/globals.sql
psql "\${new[@]}" "\${strict[@]}" -d postgres -f /tmp/globals.sql >/dev/null || stop 'Roles could not be copied.'
rm -f /tmp/globals.sql

names="select datname from pg_database where datallowconn and datname not like 'template_' order by datname"
psql "\${old[@]}" "\${strict[@]}" -d postgres -Atc "$names" >/tmp/databases
while IFS= read -r name; do
  say "Copying database $name..."
  create=(--create)
  [ "$name" != postgres ] || create=()
  pg_dump "\${old[@]}" "\${create[@]}" -d "$name" \\
    | psql "\${new[@]}" "\${strict[@]}" -d postgres >/dev/null || stop "Database $name could not be copied."
done </tmp/databases

say 'Comparing every table, sequence, object and role...'
psql "\${new[@]}" "\${strict[@]}" -d postgres -Atc "$names" | cmp -s - /tmp/databases || stop 'The database lists differ.'
while IFS= read -r name; do
  printf '%s' "$FINGERPRINT" | psql "\${old[@]}" "\${strict[@]}" -d "$name" -At >/tmp/old.txt &
  reader=$!
  printf '%s' "$FINGERPRINT" | psql "\${new[@]}" "\${strict[@]}" -d "$name" -At >/tmp/new.txt || stop "Database $name could not be checked."
  wait "$reader" || stop "Database $name could not be checked."
  [ -s /tmp/old.txt ] || stop "Database $name could not be checked."
  cmp -s /tmp/old.txt /tmp/new.txt || stop "Database $name differs after the copy."
  psql "\${new[@]}" "\${strict[@]}" -d "$name" -c 'analyze' >/dev/null || stop "Database $name could not be analyzed."
done </tmp/databases

settings=$(sed -n 's/^\\([a-z_.]*\\) *=.*/\\1/p' "$root/postgresql.auto.conf" 2>/dev/null | sort -u | tr '\\n' ' ')
[ -z "$settings" ] || say "note: Server settings from ALTER SYSTEM are not copied. Set them again if you still need them: $settings"

pg_ctl -D "$stage" -s -w -t 300 -m fast stop || stop 'PostgreSQL 19 did not shut down cleanly.'
trap - EXIT
initdb --sync-only -D "$stage" >/dev/null 2>&1 || stop 'PostgreSQL 19 could not be written to disk.'
sync
# Compose refuses to start PostgreSQL 19 on this volume until this rename.
mv -T "$stage" "$root/19/docker"
sync
say 'copied'`;

function runtimeRunner(cmd, env, cwd) {
  const call = (args) =>
    spawnSync(cmd.runtime, args, { cwd, env, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
  return {
    call,
    ok(args, message) {
      const result = call(args);
      if (result.error || result.status !== 0) throw new UpgradeError(message);
      return result.stdout.trim();
    },
  };
}

export async function upgrade({
  action = 'upgrade',
  composeDir,
  env = process.env,
  log = console.log,
}) {
  const cwd = resolveComposeDir(composeDir, env);
  const cmd = detectComposeCommand(env);
  const engine = runtimeRunner(cmd, env, cwd);
  const compose = (args) =>
    spawnSync(cmd.binary, [...cmd.prefix, ...args], {
      cwd,
      env,
      encoding: 'utf8',
      maxBuffer: 32 * 1024 * 1024,
    });

  // The resolved configuration holds passwords. It is never logged, including on failure.
  let config;
  try {
    config = JSON.parse(compose(['--profile', '*', 'config', '--format', 'json']).stdout);
  } catch {
    throw new UpgradeError(
      'The Compose configuration could not be read. Run it from the installation folder.'
    );
  }
  const { image, type, source } = readDatabaseService(config);
  if (type === 'volume' && engine.call(['volume', 'inspect', source]).status !== 0) {
    log('No database volume exists yet. Nothing to upgrade.');
    return 'empty';
  }

  const id = createHash('sha256')
    .update(type + ':' + source)
    .digest('hex')
    .slice(0, 16);
  const names = { source: 'panoptes-db-upgrade-17-' + id, target: 'panoptes-db-upgrade-19-' + id };
  const base = (name, destination, readonly = false) => [
    'run',
    '--rm',
    '--name',
    name,
    '--label',
    LABEL + '=' + id,
    '--user',
    'postgres',
    '--cap-drop',
    'ALL',
    '--security-opt',
    'no-new-privileges',
    '--shm-size',
    '256m',
    '--mount',
    `type=${type},source=${source},target=${destination}${readonly ? ',readonly' : ''}`,
    '--entrypoint',
    'bash',
  ];
  const oneShot = (script, message, readonly) =>
    engine.ok(
      [...base(names.target, DATA_ROOT, readonly), '--network', 'none', image, '-euc', script],
      message
    );

  // A killed command can leave its containers working. Never start a second copy beside them.
  const running = engine.ok(
    ['ps', '-a', '--filter', 'label=' + LABEL + '=' + id, '--format', '{{.Names}}'],
    'Running containers could not be listed.'
  );
  if (running) {
    throw new UpgradeError(
      'An earlier upgrade is still running in ' +
        running.split('\n').join(' and ') +
        '. Wait for it or stop it first.'
    );
  }

  const [old, current] = oneShot(STATE, 'The database volume could not be read.', true).split(' ');
  if (action !== 'rollback') {
    if (current === '19') {
      log('This installation already uses PostgreSQL 19.');
      return 'current';
    }
    if (old === 'none') {
      log('The database volume is empty. Nothing to upgrade.');
      return 'empty';
    }
    if (old !== '17')
      throw new UpgradeError('Unsupported PostgreSQL major version on this volume: ' + old);
    if (action === 'check') {
      log(
        'This installation still holds PostgreSQL 17 data. Run ' +
          usage.split(' [')[0] +
          ' to move it.'
      );
      return 'needed';
    }
  } else if (current !== '19' || old !== '17') {
    throw new UpgradeError(
      'There is no completed upgrade with its PostgreSQL 17 files to go back to.'
    );
  }

  log('Stopping the services...');
  if (compose(['--profile', '*', 'stop']).status !== 0) {
    throw new UpgradeError('The services could not be stopped.');
  }
  // Two servers on one data folder corrupt it, and PostgreSQL cannot see across containers.
  const filter = type === 'volume' ? ['--filter', 'volume=' + source] : [];
  const users = engine
    .ok(['ps', '-q', '--no-trunc', ...filter], 'Running containers could not be listed.')
    .split('\n')
    .filter(Boolean)
    .filter((container) => {
      if (type === 'volume') return true;
      const mounts = engine.ok(
        ['inspect', '--format', '{{range .Mounts}}{{println .Source}}{{end}}', container],
        'Running containers could not be inspected.'
      );
      return mounts.split('\n').includes(source);
    });
  if (users.length) {
    throw new UpgradeError('Another container is still using the database volume. Stop it first.');
  }

  if (action === 'rollback') {
    const kept = oneShot(ROLLBACK, 'The PostgreSQL 19 files could not be set aside.');
    log('The PostgreSQL 19 files are kept in ' + kept + ' on the volume.');
    log(
      'Start the previous release with its own Compose file. Changes made since the upgrade are not in it.'
    );
    return 'rolled_back';
  }

  const stopSource = () => engine.call(['stop', '--time', '120', names.source]);
  const interrupt = () => engine.call(['kill', names.target]);
  const signals = ['SIGINT', 'SIGTERM', 'SIGHUP'];
  for (const signal of signals) process.once(signal, interrupt);
  try {
    engine.ok(
      [
        'run',
        '--detach',
        ...base(names.source, DATA_ROOT + '/data').slice(1),
        '--network',
        'none',
        SOURCE_IMAGE,
        '-euc',
        SOURCE,
      ],
      'PostgreSQL 17 could not be started.'
    );
    const args = [
      ...base(names.target, DATA_ROOT),
      '--network',
      'container:' + names.source,
      '--env',
      'FINGERPRINT',
      image,
      '-euc',
      UPGRADE,
    ];
    const copied = await new Promise((done) => {
      const child = spawn(cmd.runtime, args, {
        cwd,
        env: { ...env, FINGERPRINT },
        stdio: ['ignore', 'pipe', 'inherit'],
      });
      let rest = '';
      let last = '';
      child.stdout.setEncoding('utf8');
      child.stdout.on('data', (chunk) => {
        const lines = (rest + chunk).split('\n');
        rest = lines.pop();
        for (const line of lines) {
          last = line;
          if (line !== 'copied') log(line);
        }
      });
      child.once('error', () => done(false));
      child.once('close', (status) => done(status === 0 && last === 'copied'));
    });
    if (!copied) {
      throw new UpgradeError(
        'The upgrade did not finish. The PostgreSQL 17 data is unchanged and still selected.'
      );
    }
  } catch (error) {
    // An unfinished copy must not keep the space PostgreSQL 17 needs to start again.
    const remove = 'rm -rf ' + DATA_ROOT + '/19/upgrade';
    const cleanup = base(names.target + '-cleanup', DATA_ROOT);
    engine.call([...cleanup, '--network', 'none', image, '-euc', remove]);
    throw error;
  } finally {
    for (const signal of signals) process.off(signal, interrupt);
    stopSource();
  }
  log('PostgreSQL 19 is ready. Start the services with docker compose up -d --wait.');
  log('The PostgreSQL 17 files stay on the volume for ' + usage.split(' [')[0] + ' --rollback.');
  return 'upgraded';
}

if (isCommand(import.meta)) {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) console.log(usage);
  else if (options.error) {
    console.error('Usage is ' + usage);
    process.exitCode = 2;
  } else {
    try {
      const state = await upgrade(options);
      if (options.action === 'check' && state === 'needed') process.exitCode = 3;
    } catch (error) {
      console.error(error instanceof UpgradeError ? error.message : 'The upgrade failed.');
      process.exitCode = 1;
    }
  }
}

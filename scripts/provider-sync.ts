// The host and worker share only the inbox. Neither needs access to the other's
// credentials, environment, private program directory or command line.
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import {
  PROVIDER_FRESH_MS,
  PROVIDER_SNAPSHOT_LIMIT,
  providerSnapshotSchema,
  type ProviderSnapshot,
} from '@panoptes/core/providers';
import { isCommand } from './entrypoint.mjs';
import {
  cliEnvironment,
  pausesSchema,
  readSnapshots,
  sourceFor,
  syncConfig,
  type SyncConfig,
} from './provider-source.js';

export const serviceLabel = 'io.panoptes.provider-sync';
const help = [
  'Mac provider reader',
  '  pnpm run providers:build',
  '  node dist/provider-sync.mjs check targets.private',
  '  node dist/provider-sync.mjs prepare targets.private',
  '  node dist/provider-sync.mjs status',
  'Check reads the selected sites and private repositories with the signed-in CLIs.',
  'Prepare stages a private copy for launchd. Activate it separately.',
  'Status checks only local files. See docs/provider-sync.md for activation and removal.',
].join('\n');

class SetupError extends Error {}
export function requireOwned(path: string, mode: number) {
  const stats = lstatSync(path);
  if (
    !stats.isDirectory() ||
    stats.uid !== process.getuid?.() ||
    (stats.mode & 0o777) !== mode ||
    realpathSync(path) !== path
  )
    throw new SetupError('Check the location, ownership and permissions of the reader directory.');
}
export function plainFile(path: string, mode: number, limit: number): unknown {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = fstatSync(fd);
    if (
      !info.isFile() ||
      info.nlink !== 1 ||
      info.uid !== process.getuid?.() ||
      (info.mode & 0o777) !== mode ||
      info.size > limit
    )
      throw new SetupError('Check the selected file type, owner, size and permissions.');
    return JSON.parse(readFileSync(fd, 'utf8')) as unknown;
  } finally {
    closeSync(fd);
  }
}
export function readTargets(path: string) {
  const result = syncConfig.safeParse(plainFile(path, 0o600, 32 * 1024));
  if (!result.success) throw new SetupError('Check the target list against the provider guide.');
  return result.data;
}
function writeNew(path: string, value: Buffer | string, mode: number) {
  const fd = openSync(path, 'wx', 0o600);
  try {
    writeFileSync(fd, value);
    fchmodSync(fd, mode);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}
const xml = (s: string) =>
  s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
export const folderFor = (home: string) =>
  join(home, 'Library', 'Application Support', 'Panoptes', 'Provider sync');
export function requireRelayAlias(alias: string) {
  if (!/^[A-Za-z][A-Za-z0-9_-]{0,62}$/.test(alias)) throw new SetupError('Check the SSH alias.');
}
export function launchFile(home: string, node: string, relay?: string) {
  if (relay !== undefined) requireRelayAlias(relay);
  const folder = folderFor(home);
  const args = [
    '/usr/bin/env',
    '-i',
    // macOS env expands the current login's socket without starting a shell.
    // Do not store an agent path in the plist or inherit the rest of the session.
    ...(relay ? ['-S', 'SSH_AUTH_SOCK=${SSH_AUTH_SOCK}'] : []),
    'HOME=' + home,
    'PATH=' + cliEnvironment(home).PATH,
    '/usr/bin/lockf',
    '-k',
    '-s',
    '-t',
    '0',
    join(folder, 'cycle.lock'),
    node,
    ...(relay
      ? [join(folder, 'provider-relay.mjs'), 'cycle', relay]
      : [join(folder, 'provider-sync.mjs'), 'collect']),
  ];
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0"><dict>',
    '<key>Label</key><string>' + serviceLabel + '</string>',
    '<key>ProgramArguments</key><array>',
    ...args.map((arg) => '<string>' + xml(arg) + '</string>'),
    '</array>',
    '<key>RunAtLoad</key><true/>',
    '<key>ProcessType</key><string>Background</string>',
    '<key>StartInterval</key><integer>300</integer>',
    '<key>ThrottleInterval</key><integer>30</integer>',
    '</dict></plist>',
    '',
  ].join('\n');
}
export function composeFile(home: string, config: SyncConfig) {
  const { netlify, dependabot } = config;
  const environment = {
    PANOPTES_PROVIDER_NETLIFY_LOCAL_SITES: netlify.map((t) => t.alias + '=' + t.site_id).join(','),
    PANOPTES_PROVIDER_DEPENDABOT_REPOS: dependabot
      .map((t) => t.alias + '=' + t.repository)
      .join(','),
  };
  // JSON is a YAML subset. Compose interpolates dollar signs even in a path.
  const mount = {
    type: 'bind',
    source: join(folderFor(home), 'inbox').replaceAll('$', () => '$$'),
    target: '/run/panoptes/providers',
    read_only: true,
    bind: { create_host_path: false },
  };
  return (
    JSON.stringify({ services: { worker: { environment, volumes: [mount] } } }, null, 2) + '\n'
  );
}

export function stage(home: string, node: string, program: Buffer, config: SyncConfig) {
  const folder = folderFor(home);
  const parent = dirname(folder);
  if (!existsSync(parent)) mkdirSync(parent, { mode: 0o700 });
  requireOwned(parent, 0o700);
  if (existsSync(folder))
    throw new SetupError('A reader is already installed. See the update steps in the guide.');
  const staging = join(parent, '.prepare-' + randomUUID());
  mkdirSync(staging, { mode: 0o700 });
  requireOwned(staging, 0o700);
  // Only the inbox is mounted. Docker runs the worker as its own unprivileged
  // user. The outer 0700 directory restricts all local access on the host.
  const inbox = join(staging, 'inbox');
  mkdirSync(inbox, { mode: 0o700 });
  chmodSync(inbox, 0o755);
  writeNew(join(staging, 'provider-sync.mjs'), program, 0o600);
  writeNew(join(staging, 'targets.private'), JSON.stringify(config), 0o600);
  writeNew(join(staging, serviceLabel + '.plist'), launchFile(home, node), 0o600);
  writeNew(join(staging, 'compose.override.yaml'), composeFile(home, config), 0o600);
  renameSync(staging, folder);
  return folder;
}
export function publish(folder: string, input: ProviderSnapshot) {
  requireOwned(folder, 0o700);
  const inbox = join(folder, 'inbox');
  requireOwned(inbox, 0o755);
  const record = providerSnapshotSchema.parse(input);
  const content = JSON.stringify(record);
  if (Buffer.byteLength(content) > PROVIDER_SNAPSHOT_LIMIT)
    throw new SetupError('Oversized provider data.');
  const temp = join(folder, '.observation-' + randomUUID());
  try {
    writeNew(temp, content, 0o444);
    renameSync(temp, join(inbox, record.source + '.json'));
  } finally {
    if (existsSync(temp)) unlinkSync(temp);
  }
}

export function targets(config: SyncConfig) {
  return [
    ...config.netlify.map((t) => ({
      alias: t.alias,
      source: sourceFor('netlify', t.site_id),
      resource: t.site_id,
    })),
    ...config.dependabot.map((t) => ({
      alias: t.alias,
      source: sourceFor('dependabot', t.repository),
      resource: t.repository,
    })),
  ];
}
function staged(folder: string, source: string, resource: string) {
  const file = join(folder, 'inbox', source + '.json');
  return checkedSnapshot(plainFile(file, 0o444, PROVIDER_SNAPSHOT_LIMIT), source, resource);
}

export function checkedSnapshot(input: unknown, source: string, resource: string) {
  const snapshot = providerSnapshotSchema.parse(input);
  const age = Date.now() - Date.parse(snapshot.observed_at);
  if (
    snapshot.source !== source ||
    age > PROVIDER_FRESH_MS ||
    age < -60_000 ||
    (!('error' in snapshot) &&
      (snapshot.provider === 'dependabot' ? snapshot.repository : snapshot.site.id) !== resource)
  )
    throw new SetupError('Check the local result.');
  return snapshot;
}
function summary(snapshot: ProviderSnapshot) {
  if ('error' in snapshot) return snapshot.error;
  if (snapshot.provider === 'netlify')
    return snapshot.site.published_deploy?.context ?? 'unpublished';
  const open = snapshot.alerts.filter((a) => a.state === 'open').length;
  return open + ' open of ' + snapshot.alerts.length + ' saved alerts';
}
export function reportStatus(
  config: SyncConfig,
  folder: string,
  output = (line: string) => console.log(line)
) {
  requireOwned(folder, 0o700);
  requireOwned(join(folder, 'inbox'), 0o755);
  let failed = false;
  for (const { alias, source, resource } of targets(config)) {
    try {
      const result = staged(folder, source, resource);
      if ('error' in result) failed = true;
      output([result.provider, alias, result.observed_at, summary(result)].join(' '));
    } catch {
      output(alias + ' has no current, valid result. Check the local reader.');
      failed = true;
    }
  }
  return failed ? 1 : 0;
}
export function collectAll(
  config: SyncConfig,
  folder: string,
  save: boolean,
  read?: Parameters<typeof readSnapshots>[1],
  now = () => new Date(),
  output = (line: string) => console.log(line),
  published?: Set<string>
) {
  if (save) {
    requireOwned(folder, 0o700);
    requireOwned(join(folder, 'inbox'), 0o755);
  }
  const path = join(folder, 'retry.private');
  const aliases = new Map(targets(config).map((t) => [t.source, t.alias]));
  if (existsSync(path)) requireOwned(folder, 0o700);
  const pauses = pausesSchema.parse(existsSync(path) ? plainFile(path, 0o600, 1024) : {});
  let saved = JSON.stringify(pauses);
  let failed = false;
  for (const result of readSnapshots(config, read, now, pauses)) {
    const alias = aliases.get(result.source);
    if (!alias) throw new SetupError('Check the scope of the reader.');
    if ('error' in result) failed = true;
    if (!save) {
      output([result.provider, alias, result.observed_at, summary(result)].join(' '));
      continue;
    }
    const next = JSON.stringify(pauses);
    if (next !== saved) {
      const temp = join(folder, '.retry-' + randomUUID());
      try {
        writeNew(temp, next, 0o600);
        renameSync(temp, path);
        saved = next;
      } catch {
        failed = true;
        output('Check the private retry file.');
      } finally {
        if (existsSync(temp)) unlinkSync(temp);
      }
    }
    try {
      publish(folder, result);
      // A failed write can leave a previous cycle's still-fresh projection behind.
      published?.add(result.source);
    } catch {
      failed = true;
      output('Could not replace the result for ' + alias + '.');
    }
  }
  return failed ? 1 : 0;
}
export function readerNode(home: string) {
  const node = ['/opt/homebrew/bin/node', '/usr/local/bin/node'].find(existsSync);
  if (!node) throw new SetupError('Install Homebrew Node.js 24 or newer.');
  const check = spawnSync(node, ['--version'], {
    env: cliEnvironment(home),
    encoding: 'utf8',
    timeout: 5000,
  });
  const major = /^v(\d+)\./.exec(check.stdout)?.[1];
  if (check.status !== 0 || !major || Number(major) < 24)
    throw new SetupError('Update Homebrew Node.js to 24 or newer.');
  return node;
}
export function run(args: string[]) {
  const [mode, target] = args;
  if (mode === '--help' && args.length === 1) {
    console.log(help);
    return 0;
  }
  if (
    mode === 'prepare' || mode === 'check'
      ? args.length !== 2 || !target
      : (mode !== 'collect' && mode !== 'status') || args.length !== 1
  )
    throw new SetupError(help);
  const home = homedir();
  const folder = folderFor(home);
  if (!target) requireOwned(folder, 0o700);
  const config = readTargets(target ? resolve(target) : join(folder, 'targets.private'));
  if (mode === 'prepare') {
    if (process.platform !== 'darwin' || basename(import.meta.filename) !== 'provider-sync.mjs')
      throw new SetupError('Run the bundled reader on your Mac.');
    const node = readerNode(home);
    stage(home, node, readFileSync(import.meta.filename), config);
    console.log('Reader prepared. Follow the activation steps in docs/provider-sync.md.');
    return 0;
  }
  if (mode === 'collect' && import.meta.filename !== join(folder, 'provider-sync.mjs'))
    throw new SetupError('Start the installed reader through launchd.');
  return mode === 'status'
    ? reportStatus(config, folder)
    : collectAll(config, folder, mode === 'collect');
}
// The relay bundle reuses these helpers and owns its own command line.
if (isCommand(import.meta) && /^provider-sync\.(?:ts|mjs)$/.test(basename(import.meta.filename))) {
  process.umask(0o077);
  try {
    process.exitCode = run(process.argv.slice(2));
  } catch (error) {
    console.error(
      error instanceof SetupError
        ? error.message
        : 'Reader unavailable. Check the target list and private installation.'
    );
    process.exitCode = 1;
  }
}

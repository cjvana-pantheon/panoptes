// Relay only the projections produced by the read-only Mac provider reader.
// Both hosts check their own target selection. The worker gets only the inbox.
import { spawnSync, type SpawnSyncOptions } from 'node:child_process';
import { createHash } from 'node:crypto';
import { closeSync, constants, mkdirSync, openSync, rmdirSync } from 'node:fs';
import { homedir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import {
  PROVIDER_SNAPSHOT_LIMIT,
  providerSnapshotSchema,
  type ProviderSnapshot,
} from '@panoptes/core/providers';
import { isCommand } from './entrypoint.mjs';
import {
  checkedSnapshot,
  collectAll,
  folderFor,
  launchFile,
  plainFile,
  publish,
  readTargets,
  readerNode,
  requireOwned,
  requireRelayAlias,
  targets,
} from './provider-sync.js';

const help = [
  'Mac provider relay',
  '  node dist/provider-relay.mjs launch-file <ssh-alias>   Print the opt-in launchd plist.',
  '  node dist/provider-relay.mjs send <ssh-alias>          Forward existing fresh results.',
  '  node provider-relay.mjs cycle <ssh-alias>              Installed reader only.',
  '  node provider-relay.mjs receive                        Server only.',
].join('\n');
const receiver = 'exec "$HOME/.local/share/panoptes-shared-desk/reader/receive"';
const failed = () => new Error('Check the provider relay installation and private connection.');

function selection(folder: string) {
  requireOwned(folder, 0o700);
  requireOwned(join(folder, 'inbox'), 0o755);
  const config = readTargets(join(folder, 'targets.private'));
  const scopes = new Map(targets(config).map((t) => [t.source, t.resource]));
  const check = (input: unknown, source: string) => {
    const resource = scopes.get(source);
    if (!resource) throw failed();
    const result = checkedSnapshot(input, source, resource);
    if (
      result.provider === 'netlify' &&
      'site' in result &&
      result.site.published_deploy &&
      result.site.published_deploy.context !==
        config.netlify.find((site) => site.site_id === resource)?.environment
    )
      throw failed();
    return result;
  };
  // Hash the parsed selection, including account, branch and environment pins.
  // Both hosts can order targets independently. No target list goes on the wire.
  const digest = createHash('sha256')
    .update(
      JSON.stringify({
        ...config,
        netlify: config.netlify.map((t) => JSON.stringify(t)).sort(),
        dependabot: config.dependabot.map((t) => JSON.stringify(t)).sort(),
      })
    )
    .digest('hex');
  return { config, scopes, check, digest };
}

function stored(folder: string, source: string) {
  return plainFile(join(folder, 'inbox', source + '.json'), 0o444, PROVIDER_SNAPSHOT_LIMIT);
}

function control(home: string) {
  const path = join(home, '.ssh');
  const socket = join(path, 'panoptes-%C');
  // Reserve room for the expanded connection hash and OpenSSH's temporary suffix.
  if (!home.includes('%') && Buffer.byteLength(socket) + 38 + 18 < 104) {
    try {
      requireOwned(path, 0o700);
      return ['-S', socket, '-oControlMaster=auto', '-oControlPersist=600'];
    } catch {
      // No private socket directory. Use an independent connection.
    }
  }
  return ['-S', 'none', '-oControlMaster=no'];
}

type Transport = (binary: string, args: string[], options: SpawnSyncOptions) => number | null;
const ssh: Transport = (binary, args, options) => {
  const r = spawnSync(binary, args, options);
  return r.error ? null : r.status;
};

const header = (selection: string, count: number) => JSON.stringify({ relay: 1, selection, count });

export function send(home: string, alias: string, transport: Transport = ssh) {
  requireRelayAlias(alias);
  return forward(home, alias, selection(folderFor(home)), transport);
}

export function cycle(
  home: string,
  alias: string,
  transport: Transport = ssh,
  read?: Parameters<typeof collectAll>[3]
) {
  requireRelayAlias(alias);
  const folder = folderFor(home);
  const selected = selection(folder);
  const published = new Set<string>();
  const collected = collectAll(selected.config, folder, true, read, undefined, () => {}, published);
  // A single failed read must not suppress delivery of error envelopes or other results.
  const sent = forward(home, alias, selected, transport, published);
  return collected || sent;
}

function forward(
  home: string,
  alias: string,
  { scopes, check, digest }: ReturnType<typeof selection>,
  transport: Transport,
  published?: Set<string>
) {
  const folder = folderFor(home);
  const lines: string[] = [];
  let incomplete = false;
  for (const source of scopes.keys()) {
    if (published && !published.has(source)) {
      incomplete = true;
      continue;
    }
    try {
      const record = check(stored(folder, source), source);
      const line = JSON.stringify(record);
      if (Buffer.byteLength(line) > PROVIDER_SNAPSHOT_LIMIT) throw failed();
      lines.push(line);
      if ('error' in record) incomplete = true;
    } catch {
      incomplete = true;
    }
  }
  if (!lines.length) return 1;
  const args = [
    '-T',
    '-oBatchMode=yes',
    '-oStrictHostKeyChecking=yes',
    '-oUpdateHostKeys=no',
    '-oForwardAgent=no',
    '-oForwardX11=no',
    '-oClearAllForwardings=yes',
    '-oConnectTimeout=15',
    ...control(home),
    alias,
    receiver,
  ];
  const agent = process.env.SSH_AUTH_SOCK;
  const status = transport('/usr/bin/ssh', args, {
    cwd: home,
    env: {
      HOME: home,
      PATH: '/usr/bin:/bin',
      ...(agent && isAbsolute(agent) ? { SSH_AUTH_SOCK: agent } : {}),
    },
    shell: false,
    timeout: 120_000,
    killSignal: 'SIGKILL',
    input: [header(digest, lines.length), ...lines].join('\n') + '\n',
    stdio: ['pipe', 'ignore', 'ignore'],
  });
  if (status !== 0 && !(status === 1 && lines.length < scopes.size)) throw failed();
  return incomplete ? 1 : 0;
}

// The receiver reads the whole bounded batch before writing. Truncated output,
// extra frames and duplicate targets cannot be mistaken for a complete transfer.
async function frames(input: AsyncIterable<Buffer>, count: number, digest: string) {
  const headerLimit = Buffer.byteLength(header(digest, count));
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of input) {
    size += chunk.length;
    if (size > headerLimit + 1 + (PROVIDER_SNAPSHOT_LIMIT + 1) * count) throw failed();
    chunks.push(chunk);
  }
  const bytes = Buffer.concat(chunks);
  if (bytes.at(-1) !== 10) throw failed();
  const split = bytes.indexOf(10);
  if (split <= 0 || split > headerLimit) throw failed();
  const result: Buffer[] = [];
  for (let start = split + 1; start < bytes.length;) {
    const end = bytes.indexOf(10, start);
    if (result.length >= count || end <= start || end - start > PROVIDER_SNAPSHOT_LIMIT)
      throw failed();
    result.push(bytes.subarray(start, end));
    start = end + 1;
  }
  // Compare canonical headers, including the actual number of received lines.
  // Even a clean EOF immediately after a complete row can mean truncation.
  if (
    !result.length ||
    !bytes.subarray(0, split).equals(Buffer.from(header(digest, result.length)))
  )
    throw failed();
  return result;
}

// Serialize the comparison and rename across overlapping invocations. Linux
// retains the advisory lock on the shared open file description until close.
function locked(folder: string, replace: () => void) {
  if (process.platform !== 'linux') {
    const guard = join(folder, '.relay-lock');
    mkdirSync(guard, { mode: 0o700 });
    try {
      return replace();
    } finally {
      rmdirSync(guard);
    }
  }
  const fd = openSync(folder, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try {
    const lock = spawnSync('/usr/bin/flock', ['--wait', '5', '3'], {
      env: {},
      stdio: ['ignore', 'ignore', 'ignore', fd],
      timeout: 6_000,
      killSignal: 'SIGKILL',
    });
    if (lock.status !== 0 || lock.error) throw failed();
    replace();
  } finally {
    closeSync(fd);
  }
}

function apply(folder: string, record: ProviderSnapshot) {
  let previous;
  try {
    previous = providerSnapshotSchema.parse(stored(folder, record.source));
  } catch (error) {
    if (!(error instanceof Error && 'code' in error && error.code === 'ENOENT')) throw failed();
  }
  if (previous) {
    const delta = Date.parse(record.observed_at) - Date.parse(previous.observed_at);
    if (delta === 0 && JSON.stringify(record) === JSON.stringify(previous)) return;
    if (delta <= 0 || previous.source !== record.source) throw failed();
  }
  publish(folder, record);
}

export async function receive(home: string, input: AsyncIterable<Buffer>) {
  const folder = join(home, '.local', 'share', 'panoptes-shared-desk', 'reader');
  const { scopes, digest } = selection(folder);
  const lines = await frames(input, scopes.size, digest);
  const records = new Map<string, unknown>();
  let incomplete = false;
  const decoder = new TextDecoder('utf-8', { fatal: true });
  for (const line of lines) {
    const value: unknown = JSON.parse(decoder.decode(line));
    if (
      !value ||
      typeof value !== 'object' ||
      !('source' in value) ||
      typeof value.source !== 'string' ||
      records.has(value.source)
    )
      throw failed();
    records.set(value.source, value);
  }
  locked(folder, () => {
    // A target can be retired while stdin is arriving or the lock is held elsewhere.
    const current = selection(folder);
    if (current.digest !== digest) throw failed();
    for (const [source, value] of records) {
      try {
        apply(folder, current.check(value, source));
      } catch {
        // One expired, malformed or unwritable target need not block the others.
        incomplete = true;
      }
    }
  });
  if (incomplete) throw failed();
  return lines.length < scopes.size ? 1 : 0;
}

function printLaunchFile(home: string, alias: string) {
  requireRelayAlias(alias);
  if (process.platform !== 'darwin') throw failed();
  const plist = launchFile(home, readerNode(home), alias);
  const validation = spawnSync('/usr/bin/plutil', ['-lint', '-'], {
    input: plist,
    env: {},
    stdio: ['pipe', 'ignore', 'ignore'],
    timeout: 5000,
  });
  if (validation.status !== 0 || validation.error) throw failed();
  process.stdout.write(plist);
}

if (isCommand(import.meta)) {
  process.umask(0o077);
  const [command, alias] = process.argv.slice(2);
  try {
    if (command === 'launch-file' && process.argv.length === 4 && alias) {
      printLaunchFile(homedir(), alias);
    } else if ((command === 'send' || command === 'cycle') && process.argv.length === 4 && alias) {
      const home = homedir();
      if (
        command === 'cycle' &&
        import.meta.filename !== join(folderFor(home), 'provider-relay.mjs')
      )
        throw failed();
      process.exitCode = command === 'send' ? send(home, alias) : cycle(home, alias);
      if (process.exitCode === 1)
        console.error('Check the Mac reader for missing results or provider failures.');
    } else if (command === 'receive' && process.argv.length === 3) {
      const timer = setTimeout(() => process.stdin.destroy(failed()), 120_000);
      try {
        process.exitCode = await receive(homedir(), process.stdin);
      } finally {
        clearTimeout(timer);
      }
    } else if (command === '--help' && process.argv.length === 3) {
      console.log(help);
    } else {
      console.error(help);
      process.exitCode = 2;
    }
  } catch {
    console.error(failed().message);
    process.exitCode = 2;
  }
}

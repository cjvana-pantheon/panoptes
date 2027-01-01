// Repository code gets a separate Linux namespace sandbox, never the scanner's filesystem,
// processes, sockets or credentials. There is deliberately no unconfined fallback.
import { access, constants, realpath } from 'node:fs/promises';
import path from 'node:path';
import type { BuildCommand, BuildResult, BuildRunOptions } from './offensive.js';

export const BUILD_SANDBOX_BINARY = '/usr/bin/bwrap';
export const MAX_BUILD_SCRATCH_BYTES = 512 * 1024 * 1024;
const TEMP_BYTES = 16 * 1024 * 1024;
const BUILD_PATH = '/usr/local/bin:/usr/bin:/bin';
const SANDBOX_UNAVAILABLE =
  'Repository builds require Linux bubblewrap with working user, mount, PID and network namespaces; no unconfined fallback is permitted.';

export async function assertBuildToolchainSecretPaths(
  env: Readonly<Record<string, string | undefined>>
): Promise<void> {
  for (const [name, value] of Object.entries(env)) {
    if (
      !name.startsWith('PANOPTES_') ||
      !/(?:_FILE|_PATH)$/.test(name) ||
      !/(?:TOKEN|SECRET|CREDS|KUBECONFIG|(?:^|_)KEY|GCP_SA|MONITOR_CONFIG)/.test(name) ||
      value === undefined ||
      !value.startsWith('/')
    )
      continue;
    const resolved = await realpath(value).catch(() => path.resolve(value));
    if (
      ['/usr', '/bin', '/lib', '/lib64'].some(
        (root) => resolved === root || resolved.startsWith(`${root}/`)
      )
    )
      throw new Error(
        `Repository builds cannot expose the configured ${name} through a toolchain mount.`
      );
  }
}

export function buildSandboxArgs(maxBytes: number, sourceDirectory?: string): string[] {
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0 || maxBytes > MAX_BUILD_SCRATCH_BYTES)
    throw new Error('The repository build scratch limit is invalid.');
  return [
    '--unshare-all',
    '--unshare-user',
    '--disable-userns',
    '--die-with-parent',
    '--new-session',
    '--as-pid-1',
    '--cap-drop',
    'ALL',
    '--clearenv',
    '--setenv',
    'PATH',
    BUILD_PATH,
    '--setenv',
    'HOME',
    '/work/home',
    '--setenv',
    'CI',
    '1',
    '--setenv',
    'LANG',
    'C',
    '--setenv',
    'GIT_CONFIG_NOSYSTEM',
    '1',
    '--setenv',
    'GIT_CONFIG_GLOBAL',
    '/dev/null',
    '--setenv',
    'GIT_TERMINAL_PROMPT',
    '0',
    '--ro-bind',
    '/usr',
    '/usr',
    '--ro-bind',
    '/bin',
    '/bin',
    '--ro-bind',
    '/lib',
    '/lib',
    '--ro-bind-try',
    '/lib64',
    '/lib64',
    '--proc',
    '/proc',
    '--remount-ro',
    '/proc',
    '--dev',
    '/dev',
    '--remount-ro',
    '/dev',
    '--size',
    String(maxBytes),
    '--tmpfs',
    '/work',
    '--size',
    String(TEMP_BYTES),
    '--tmpfs',
    '/tmp',
    ...(sourceDirectory === undefined ? [] : ['--ro-bind', sourceDirectory, '/source']),
    '--remount-ro',
    '/',
    '--chdir',
    '/work',
  ];
}

type ProcessRunner = (options: BuildRunOptions) => Promise<BuildResult>;

export async function assertBuildSandbox(
  run: ProcessRunner,
  signal: AbortSignal,
  maxBytes: number
): Promise<void> {
  if (process.platform !== 'linux') throw new Error(SANDBOX_UNAVAILABLE);
  try {
    await access(BUILD_SANDBOX_BINARY, constants.X_OK);
    const result = await run({
      command: BUILD_SANDBOX_BINARY,
      args: [...buildSandboxArgs(maxBytes), '--', '/bin/true'],
      cwd: '/',
      signal,
      timeoutMs: 10_000,
    });
    if (result.exitCode !== 0 || result.aborted || result.timedOut || result.tooLarge)
      throw new Error(SANDBOX_UNAVAILABLE);
  } catch {
    throw new Error(SANDBOX_UNAVAILABLE);
  }
}

export function sandboxBuildCommand(
  command: BuildCommand,
  sourceDirectory: string,
  commit: string,
  maxBytes: number
): BuildCommand {
  if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(commit))
    throw new Error('The build commit is invalid.');
  if (!sourceDirectory.startsWith('/') || sourceDirectory.includes('\0'))
    throw new Error('The build source directory is invalid.');
  // The fixed script materializes the archive inside the quota, including tar overhead.
  // Source arguments are positional, never interpolated into executable shell text.
  const script = [
    'set -eu',
    'mkdir /work/home /work/repo',
    'git --git-dir=/source archive --format=tar "$1" > /work/source.tar',
    'tar -xf /work/source.tar -C /work/repo',
    'rm /work/source.tar',
    'shift',
    'cd /work/repo',
    'exec "$@"',
  ].join('\n');
  return {
    command: BUILD_SANDBOX_BINARY,
    args: [
      ...buildSandboxArgs(maxBytes, sourceDirectory),
      '--',
      '/bin/sh',
      '-c',
      script,
      'panoptes-build',
      commit,
      command.command,
      ...command.args,
    ],
  };
}

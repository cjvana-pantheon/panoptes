// A build's resource boundary is a mandatory, operator-delegated cgroup-v2 subtree.
// Namespace isolation alone cannot stop an untrusted build exhausting scanner memory or tasks.
import { randomUUID } from 'node:crypto';
import { mkdir, readFile, realpath, rmdir, statfs, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const CGROUP2_SUPER_MAGIC = 0x63677270;
const CGROUP_ROOT = '/sys/fs/cgroup';
const REQUIRED_CONTROLLERS = ['cpu', 'memory', 'pids'] as const;
const CLEANUP_TIMEOUT_MS = 3_000;
const LIMITS = {
  'memory.max': String(512 * 1024 * 1024),
  'memory.swap.max': '0',
  'memory.oom.group': '1',
  'pids.max': '64',
  'cpu.max': '100000 100000',
} as const;
const PREREQUISITE =
  'Repository builds require an empty, delegated cgroup-v2 subtree with cpu, memory and pids controllers at PANOPTES_SCANNER_REDTEAM_BUILD_CGROUP; no unrestricted fallback is permitted.';

export interface BuildCgroup {
  readonly directory: string;
  /** The runner must keep its execution gate closed until this resolves. */
  attach(pid: number): Promise<void>;
  /** Read-only verification for a trusted wrapper that attached itself before readiness. */
  verifyAttached(pid: number): Promise<void>;
  /** Kills every remaining descendant and waits for an empty group before removing it. */
  cleanup(): Promise<void>;
}

/** Filesystem seam for focused fault-injection; production always uses the kernel cgroup files. */
export interface BuildCgroupIo {
  realpath(directory: string): Promise<string>;
  filesystemType(directory: string): Promise<number>;
  read(this: void, file: string): Promise<string>;
  write(file: string, value: string): Promise<void>;
  mkdir(directory: string): Promise<void>;
  rmdir(directory: string): Promise<void>;
  uuid(): string;
  now(): number;
  sleep(ms: number): Promise<void>;
}

const kernelIo: BuildCgroupIo = {
  realpath,
  filesystemType: async (directory) => (await statfs(directory)).type,
  read: (file) => readFile(file, 'utf8'),
  write: (file, value) => writeFile(file, value, 'utf8'),
  mkdir: async (directory) => {
    await mkdir(directory, { mode: 0o700 });
  },
  rmdir,
  uuid: randomUUID,
  now: () => performance.now(),
  sleep,
};

function words(text: string): Set<string> {
  return new Set(text.trim().split(/\s+/).filter(Boolean));
}

function populated(events: string): boolean {
  const match = /^populated ([01])$/m.exec(events);
  if (match === null) throw new Error('The build cgroup population could not be verified.');
  return match[1] === '1';
}

/** Creates one disposable bounded child; never enables controllers or modifies ancestor limits. */
export async function createBuildCgroup(
  configuredRoot: string | undefined,
  io: BuildCgroupIo = kernelIo
): Promise<BuildCgroup> {
  if (
    configuredRoot === undefined ||
    !configuredRoot.startsWith(`${CGROUP_ROOT}/`) ||
    configuredRoot.includes('\0') ||
    path.resolve(configuredRoot) !== configuredRoot
  )
    throw new Error(PREREQUISITE);
  let root: string;
  try {
    root = await io.realpath(configuredRoot);
    if (root !== configuredRoot || (await io.filesystemType(root)) !== CGROUP2_SUPER_MAGIC)
      throw new Error(PREREQUISITE);
    if ((await io.read(path.join(root, 'cgroup.procs'))).trim() !== '')
      throw new Error(PREREQUISITE);
    const available = words(await io.read(path.join(root, 'cgroup.controllers')));
    const enabled = words(await io.read(path.join(root, 'cgroup.subtree_control')));
    if (
      !REQUIRED_CONTROLLERS.every(
        (controller) => available.has(controller) && enabled.has(controller)
      )
    )
      throw new Error(PREREQUISITE);
    if ((await io.read(path.join(root, 'cgroup.type'))).trim() !== 'domain')
      throw new Error(PREREQUISITE);
  } catch (cause) {
    throw new Error(PREREQUISITE, { cause });
  }
  const id = io.uuid();
  if (!/^[0-9a-f-]{36}$/.test(id)) throw new Error('The build resource identifier is invalid.');
  const directory = path.join(root, `panoptes-build-${id}`);
  let removed = false;
  const verifyLimits = async (): Promise<void> => {
    for (const [name, value] of Object.entries(LIMITS)) {
      const actual = (await io.read(path.join(directory, name))).trim().replace(/\s+/g, ' ');
      if (actual !== value)
        throw new Error('The private build resource limits could not be verified.');
    }
  };
  const cleanup = async (): Promise<void> => {
    if (removed) return;
    let killFailed = false;
    try {
      await io.write(path.join(directory, 'cgroup.kill'), '1');
    } catch {
      // A partial setup can be empty even if this kernel cannot provide cgroup.kill.
      // Removal is safe only after the population is independently verified as zero.
      killFailed = true;
    }
    const deadline = io.now() + CLEANUP_TIMEOUT_MS;
    for (;;) {
      if (!populated(await io.read(path.join(directory, 'cgroup.events')))) {
        try {
          await io.rmdir(directory);
          removed = true;
          return;
        } catch {
          // A just-exited task can briefly leave the cgroup busy after populated reaches zero.
        }
      } else if (killFailed) {
        throw new Error('The private build cgroup could not terminate its remaining processes.');
      }
      if (io.now() >= deadline)
        throw new Error('The private build cgroup did not become empty before cleanup timed out.');
      await io.sleep(25);
    }
  };
  try {
    await io.mkdir(directory);
  } catch (cause) {
    throw new Error(PREREQUISITE, { cause });
  }
  try {
    for (const [name, value] of Object.entries(LIMITS))
      await io.write(path.join(directory, name), value);
    await verifyLimits();
    // Validate the all-descendant kill interface while the group is still empty.
    await io.write(path.join(directory, 'cgroup.kill'), '1');
  } catch (cause) {
    try {
      await cleanup();
    } catch (cleanupCause) {
      throw new AggregateError(
        [cause, cleanupCause],
        'The private build cgroup setup and cleanup failed.',
        { cause: cleanupCause }
      );
    }
    throw new Error(PREREQUISITE, { cause });
  }
  const verifyAttached = async (pid: number): Promise<void> => {
    if (removed || !Number.isSafeInteger(pid) || pid <= 0)
      throw new Error('The build process resource membership could not be verified.');
    await verifyLimits();
    const members = words(await io.read(path.join(directory, 'cgroup.procs')));
    if (!members.has(String(pid)))
      throw new Error('The build process resource membership could not be verified.');
    await verifyLimits();
  };
  return {
    directory,
    attach: async (pid) => {
      if (removed || !Number.isSafeInteger(pid) || pid <= 0)
        throw new Error('The build process could not be attached to its resource limits.');
      await verifyLimits();
      await io.write(path.join(directory, 'cgroup.procs'), String(pid));
      await verifyAttached(pid);
    },
    verifyAttached,
    cleanup,
  };
}

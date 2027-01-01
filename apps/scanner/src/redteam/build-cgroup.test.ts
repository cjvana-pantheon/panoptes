import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { createBuildCgroup, type BuildCgroupIo } from './build-cgroup.js';

const ROOT = '/sys/fs/cgroup/example-builds';
const ID = '00000000-0000-4000-8000-000000000001';
const CHILD = `${ROOT}/panoptes-build-${ID}`;

function fixture() {
  const files = new Map<string, string>([
    [`${ROOT}/cgroup.procs`, ''],
    [`${ROOT}/cgroup.controllers`, 'cpu memory pids'],
    [`${ROOT}/cgroup.subtree_control`, 'cpu memory pids'],
    [`${ROOT}/cgroup.type`, 'domain'],
  ]);
  const operations: string[] = [];
  let clock = 0;
  let busyRemovals = 0;
  let neverEmpty = false;
  let failedWrite: string | undefined;
  let postAttachMutation = false;
  const io: BuildCgroupIo = {
    realpath: (directory) => Promise.resolve(directory),
    filesystemType: () => Promise.resolve(0x63677270),
    read: (file) => {
      operations.push(`read:${file}`);
      const value = files.get(file);
      if (value === undefined) return Promise.reject(new Error('synthetic missing file'));
      return Promise.resolve(value);
    },
    write: (file, value) => {
      operations.push(`write:${file}:${value}`);
      if (file === failedWrite) return Promise.reject(new Error('synthetic denied write'));
      files.set(file, value);
      if (file.endsWith('/cgroup.kill') && !neverEmpty)
        files.set(`${CHILD}/cgroup.events`, 'populated 0\nfrozen 0\n');
      if (file.endsWith('/cgroup.procs') && value !== '') {
        files.set(`${CHILD}/cgroup.events`, 'populated 1\nfrozen 0\n');
        if (postAttachMutation) files.set(`${CHILD}/memory.max`, 'max');
      }
      return Promise.resolve();
    },
    mkdir: (directory) => {
      operations.push(`mkdir:${directory}`);
      files.set(`${directory}/cgroup.events`, 'populated 0\nfrozen 0\n');
      files.set(`${directory}/cgroup.procs`, '');
      return Promise.resolve();
    },
    rmdir: (directory) => {
      operations.push(`rmdir:${directory}`);
      if (busyRemovals > 0) {
        busyRemovals -= 1;
        return Promise.reject(new Error('synthetic busy cgroup'));
      }
      return Promise.resolve();
    },
    uuid: () => ID,
    now: () => clock,
    sleep: (ms) => {
      clock += ms;
      return Promise.resolve();
    },
  };
  return {
    io,
    files,
    operations,
    setBusyRemovals: (count: number) => {
      busyRemovals = count;
    },
    setNeverEmpty: () => {
      neverEmpty = true;
    },
    failWrite: (file: string) => {
      failedWrite = file;
    },
    mutateAfterAttach: () => {
      postAttachMutation = true;
    },
  };
}

describe('mandatory repository build cgroup boundary', () => {
  it.each([
    undefined,
    '',
    '/sys/fs/cgroup',
    '/',
    '/tmp/fake-cgroup',
    `${ROOT}/../shared`,
    `${ROOT}/`,
  ])('rejects missing, noncanonical and shared roots: %s', async (root) => {
    const test = fixture();
    await expect(createBuildCgroup(root, test.io)).rejects.toThrow('no unrestricted fallback');
    expect(test.operations).toEqual([]);
  });

  it('rejects symlinked roots and ordinary filesystems before creating a child', async () => {
    const symlink = fixture();
    symlink.io.realpath = () => Promise.resolve('/sys/fs/cgroup/other-root');
    await expect(createBuildCgroup(ROOT, symlink.io)).rejects.toThrow('delegated cgroup-v2');
    const ordinary = fixture();
    ordinary.io.filesystemType = () => Promise.resolve(0x01021994);
    await expect(createBuildCgroup(ROOT, ordinary.io)).rejects.toThrow('delegated cgroup-v2');
    expect(
      [...symlink.operations, ...ordinary.operations].some((op) => op.startsWith('mkdir:'))
    ).toBe(false);
  });

  it.each([
    ['cgroup.procs', '123\n'],
    ['cgroup.controllers', 'cpu memory'],
    ['cgroup.subtree_control', 'memory pids'],
    ['cgroup.type', 'domain threaded'],
  ])('requires empty domain and already delegated controllers: %s', async (file, value) => {
    const test = fixture();
    test.files.set(path.join(ROOT, file), value);
    await expect(createBuildCgroup(ROOT, test.io)).rejects.toThrow('delegated cgroup-v2');
    expect(test.operations.some((op) => op.startsWith('mkdir:'))).toBe(false);
    expect(test.operations.some((op) => op.includes('write:'))).toBe(false);
  });

  it('sets and verifies exact limits before admitting a gated build PID', async () => {
    const test = fixture();
    const group = await createBuildCgroup(ROOT, test.io);
    expect(group.directory).toBe(CHILD);
    expect(test.files.get(`${CHILD}/memory.max`)).toBe('536870912');
    expect(test.files.get(`${CHILD}/memory.swap.max`)).toBe('0');
    expect(test.files.get(`${CHILD}/memory.oom.group`)).toBe('1');
    expect(test.files.get(`${CHILD}/pids.max`)).toBe('64');
    expect(test.files.get(`${CHILD}/cpu.max`)).toBe('100000 100000');
    await group.attach(345);
    const attachedAt = test.operations.indexOf(`write:${CHILD}/cgroup.procs:345`);
    expect(attachedAt).toBeGreaterThan(test.operations.indexOf(`read:${CHILD}/cpu.max`));
    expect(test.operations.slice(attachedAt + 1)).toContain(`read:${CHILD}/cgroup.procs`);
    await group.cleanup();
    expect(test.operations.at(-1)).toBe(`rmdir:${CHILD}`);
    const count = test.operations.length;
    await group.cleanup();
    expect(test.operations).toHaveLength(count);
    await expect(group.attach(345)).rejects.toThrow('could not be attached');
  });

  it('rejects changed limits before moving a build process', async () => {
    const test = fixture();
    const group = await createBuildCgroup(ROOT, test.io);
    test.files.set(`${CHILD}/memory.max`, 'max');
    await expect(group.attach(345)).rejects.toThrow('limits could not be verified');
    expect(test.operations).not.toContain(`write:${CHILD}/cgroup.procs:345`);
    await group.cleanup();
  });

  it('refuses initial limit readback mismatches and removes the empty group', async () => {
    const test = fixture();
    const read = test.io.read;
    test.io.read = (file) => (file === `${CHILD}/memory.max` ? Promise.resolve('max') : read(file));
    await expect(createBuildCgroup(ROOT, test.io)).rejects.toThrow('delegated cgroup-v2');
    expect(test.operations.at(-1)).toBe(`rmdir:${CHILD}`);
    expect(test.operations.some((op) => op.includes('/cgroup.procs:345'))).toBe(false);
  });

  it('revalidates limits after attachment before opening the caller gate', async () => {
    const test = fixture();
    const group = await createBuildCgroup(ROOT, test.io);
    test.mutateAfterAttach();
    await expect(group.attach(345)).rejects.toThrow('limits could not be verified');
    await group.cleanup();
  });

  it('requires confirmed PID membership after the kernel write', async () => {
    const test = fixture();
    const group = await createBuildCgroup(ROOT, test.io);
    const read = test.io.read;
    test.io.read = (file) => (file === `${CHILD}/cgroup.procs` ? Promise.resolve('') : read(file));
    await expect(group.attach(345)).rejects.toThrow('membership could not be verified');
    await group.cleanup();
  });

  it('verifies wrapper self-attachment without writing or migrating any PID', async () => {
    const test = fixture();
    const group = await createBuildCgroup(ROOT, test.io);
    test.files.set(`${CHILD}/cgroup.procs`, '345\n');
    const start = test.operations.length;
    await group.verifyAttached(345);
    expect(test.operations.slice(start).every((operation) => operation.startsWith('read:'))).toBe(
      true
    );
    expect(test.operations.slice(start)).toContain(`read:${CHILD}/cgroup.procs`);
    await group.cleanup();
  });

  it('does not migrate a PID when wrapper membership is missing', async () => {
    const test = fixture();
    const group = await createBuildCgroup(ROOT, test.io);
    const start = test.operations.length;
    await expect(group.verifyAttached(345)).rejects.toThrow('membership could not be verified');
    expect(test.operations.slice(start).every((operation) => operation.startsWith('read:'))).toBe(
      true
    );
    await group.cleanup();
  });

  it('blocks read-only wrapper verification when limits change after membership read', async () => {
    const test = fixture();
    const group = await createBuildCgroup(ROOT, test.io);
    test.files.set(`${CHILD}/cgroup.procs`, '345\n');
    const read = test.io.read;
    test.io.read = async (file) => {
      const value = await read(file);
      if (file === `${CHILD}/cgroup.procs`) test.files.set(`${CHILD}/pids.max`, 'max');
      return value;
    };
    const start = test.operations.length;
    await expect(group.verifyAttached(345)).rejects.toThrow('limits could not be verified');
    expect(test.operations.slice(start).every((operation) => operation.startsWith('read:'))).toBe(
      true
    );
    await group.cleanup();
  });

  it.each([0, -1, 1.5, Number.NaN])('rejects an invalid PID: %s', async (pid) => {
    const test = fixture();
    const group = await createBuildCgroup(ROOT, test.io);
    await expect(group.attach(pid)).rejects.toThrow('could not be attached');
    await group.cleanup();
  });

  it('cleans a partially configured empty child without changing ancestor files', async () => {
    const test = fixture();
    test.failWrite(`${CHILD}/memory.swap.max`);
    await expect(createBuildCgroup(ROOT, test.io)).rejects.toThrow('delegated cgroup-v2');
    expect(test.operations).toContain(`write:${CHILD}/cgroup.kill:1`);
    expect(test.operations).toContain(`rmdir:${CHILD}`);
    expect(test.operations.some((op) => op.startsWith(`write:${ROOT}/cgroup.`))).toBe(false);
  });

  it('refuses a kernel without all-descendant kill support and removes the empty child', async () => {
    const test = fixture();
    test.failWrite(`${CHILD}/cgroup.kill`);
    await expect(createBuildCgroup(ROOT, test.io)).rejects.toThrow('delegated cgroup-v2');
    expect(test.operations.at(-1)).toBe(`rmdir:${CHILD}`);
  });

  it('kills descendants and retries transient busy removal after populated reaches zero', async () => {
    const test = fixture();
    const group = await createBuildCgroup(ROOT, test.io);
    await group.attach(345);
    test.setBusyRemovals(2);
    const start = test.operations.length;
    await group.cleanup();
    expect(test.operations[start]).toBe(`write:${CHILD}/cgroup.kill:1`);
    expect(test.operations.filter((op) => op === `rmdir:${CHILD}`)).toHaveLength(3);
  });

  it('never removes a populated cgroup when descendant termination cannot be verified', async () => {
    const test = fixture();
    const group = await createBuildCgroup(ROOT, test.io);
    await group.attach(345);
    test.setNeverEmpty();
    await expect(group.cleanup()).rejects.toThrow('cleanup timed out');
    expect(test.operations).not.toContain(`rmdir:${CHILD}`);
  });

  it('reports kill denial without removing a group that still contains processes', async () => {
    const test = fixture();
    const group = await createBuildCgroup(ROOT, test.io);
    await group.attach(345);
    test.failWrite(`${CHILD}/cgroup.kill`);
    await expect(group.cleanup()).rejects.toThrow('could not terminate');
    expect(test.operations).not.toContain(`rmdir:${CHILD}`);
  });
});

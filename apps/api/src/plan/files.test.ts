import { randomUUID } from 'node:crypto';
import { mkdtemp, readdir, rm, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { expect, it, vi } from 'vitest';
import { startServer } from '../server.js';
import { exampleProvider } from './__tests__/provider.js';
import { PlanFiles } from './files.js';

function profiles(check: (db: Sql, root: string, files: PlanFiles) => Promise<void>) {
  return withRuntimeTestDb(async (db) => {
    const root = await mkdtemp(join(tmpdir(), 'profile-recovery-'));
    try {
      await check(db, root, new PlanFiles(root, db));
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
}

async function oldHome(files: PlanFiles, id: string) {
  const home = await files.create(id);
  const path = files.directory(id, home);
  await utimes(path, 100, 100);
  return { name: basename(path), home };
}

it('starts the API with one unreadable account, preserves the profile and still cleans up healthy accounts', () =>
  profiles(async (db, root, files) => {
    const invalid = randomUUID();
    const healthy = randomUUID();
    const broken = await oldHome(files, invalid);
    const selected = await oldHome(files, healthy);
    const expired = await oldHome(files, healthy);
    await writeFile(join(root, invalid + '.local'), 'invalid fixture text', { mode: 0o600 });
    await files.use(healthy, (s) => {
      s.selected = selected.home;
      return Promise.resolve();
    });
    const warnings = vi.spyOn(process.stderr, 'write').mockReturnValue(true);
    try {
      const { transport, setup } = exampleProvider();
      const server = await startServer({
        db,
        hostname: '127.0.0.1',
        port: 0,
        planDirectory: root,
        planTransport: transport,
        log: () => {},
      });
      try {
        const response = await fetch('http://127.0.0.1:' + server.port + '/healthz');
        expect(response.ok).toBe(true);
        expect(await response.json()).toMatchObject({ ok: true });
      } finally {
        await server.stop();
      }
      expect(setup.inspections).toBe(0);
      expect(setup.attempts).toBe(0);
      const log = warnings.mock.calls.map(([line]) => String(line)).join('');
      expect(log).toContain('Local profile cleanup');
      for (const value of [invalid, healthy, broken.name, root, 'invalid fixture text'])
        expect(log).not.toContain(value);
    } finally {
      warnings.mockRestore();
    }
    const remaining = await readdir(root);
    expect(remaining).toContain(broken.name);
    expect(remaining).toContain(selected.name);
    expect(remaining).not.toContain(expired.name);
    await expect(files.use(invalid, () => Promise.resolve())).rejects.toThrow();
    await expect(files.use(healthy, (s) => Promise.resolve(s.selected))).resolves.toBe(
      selected.home
    );
  }));

it('retains pending updates on failure and acknowledges only the records the reader saw', () =>
  profiles(async (db, root, files) => {
    const id = randomUUID();
    const other = randomUUID();
    const update = {
      profile: randomUUID(),
      runner: randomUUID(),
      model: 'example',
      issue: 'limit' as const,
      retryAt: 100,
    };
    await files.defer(id, update);
    await files.defer(other, update);
    const records = async () =>
      (
        await Promise.all([id, other].map((account) => readdir(join(root, account + '.holds'))))
      ).flat();
    const seen: number[] = [];
    const recover = (_: unknown, row: { retryAt: number }) => {
      seen.push(row.retryAt);
      return Promise.resolve();
    };
    await expect(
      files.use(
        id,
        () => Promise.resolve(),
        () => Promise.reject(new Error('Read interrupted'))
      )
    ).rejects.toThrow('Read interrupted');
    expect(await records()).toHaveLength(2);
    await files.use(id, () => files.defer(id, { ...update, retryAt: 200 }), recover);
    expect(await records()).toHaveLength(2);
    await files.use(id, () => Promise.resolve(), recover);
    expect(seen).toEqual([100, 200]);
    expect(await records()).toHaveLength(1);
    await files.use(other, () => Promise.resolve(), recover);
    expect(await records()).toHaveLength(0);
  }));

it('stops before new work if a recovered status cannot be acknowledged', () =>
  profiles(async (_db, root, files) => {
    const id = randomUUID();
    const dir = join(root, id + '.holds');
    await files.defer(id, {
      profile: randomUUID(),
      runner: randomUUID(),
      model: 'example',
      issue: 'limit',
      retryAt: 100,
    });
    const [name] = await readdir(dir);
    if (!name) throw new Error('Expected a saved update');
    const run = vi.fn(() => Promise.resolve());
    await expect(
      files.use(id, run, async (s) => {
        s.problem = 'limit';
        // Simulate an acknowledgement failure after reading, before cleanup.
        await rm(join(dir, name));
      })
    ).rejects.toMatchObject({ code: 'ENOENT' });
    expect(run).not.toHaveBeenCalled();
    expect(await files.use(id, (s) => Promise.resolve(s.problem))).toBe('limit');
  }));

it('leaves contended homes alone and reclaims abandoned homes after the lock clears', () =>
  profiles(async (db, root, files) => {
    const account = randomUUID();
    const stale = await oldHome(files, account);
    const competing = new PlanFiles(root, db);
    const warnings = vi.spyOn(process.stderr, 'write').mockReturnValue(true);
    try {
      await files.use(account, async () => {
        await competing.initialize();
        expect(await readdir(root)).toContain(stale.name);
      });
      expect(warnings).toHaveBeenCalledTimes(1);
      await competing.prune();
      expect(await readdir(root)).not.toContain(stale.name);
    } finally {
      warnings.mockRestore();
    }
  }));

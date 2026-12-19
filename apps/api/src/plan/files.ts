import { randomBytes, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { open, rename, lstat, readdir, mkdir, unlink, rm } from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import { modelChoice, planProblem } from '@panoptes/core/chatgpt';
import { PanoptesError } from '@panoptes/core';
import type { Sql } from '@panoptes/db';

// The desk owns only its local investigator grant. Each Codex profile lives in
// a separate private home. Only the official CLI handles its ChatGPT credentials.
const state = z.strictObject({
  remaining: z.number().min(0).max(100).nullable(),
  selected: z.guid().nullable(),
  local: z.string().max(128).nullable(),
  models: z.array(modelChoice).max(200),
  model: modelChoice.shape.slug.nullable(),
  needsModelChoice: z.boolean().default(false),
  welcomed: z.boolean(),
  problem: planProblem.nullable(),
  nextAttempt: z.int().nonnegative(),
});
export type State = z.infer<typeof state>;
// No grant, case data or provider response belongs in a deferred status update.
const deferredProblem = z.strictObject({
  profile: z.guid(),
  runner: z.guid(),
  model: modelChoice.shape.slug,
  issue: planProblem,
  retryAt: z.int().nonnegative(),
});
export type DeferredProblem = z.infer<typeof deferredProblem>;
export type ProfileLock = 'immediate' | 'status';
const blank = (): State => ({
  remaining: null,
  selected: null,
  local: null,
  models: [],
  model: null,
  needsModelChoice: false,
  welcomed: false,
  problem: null,
  nextAttempt: 0,
});
const owner = (uid: number, mode: number) =>
  (!process.getuid || uid === process.getuid()) && (mode & 0o077) === 0;
function absent(e: unknown) {
  return e instanceof Error && 'code' in e && e.code === 'ENOENT';
}
async function read(file: string) {
  const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const info = await handle.stat();
    if (
      !info.isFile() ||
      info.nlink !== 1 ||
      info.size > 8 * 1024 * 1024 ||
      !owner(info.uid, info.mode)
    )
      throw new Error('Check local storage');
    return await handle.readFile('utf8');
  } finally {
    await handle.close();
  }
}
async function write(file: string, body: string) {
  const tmp = file + '.' + randomBytes(12).toString('hex');
  const handle = await open(tmp, 'wx', 0o600);
  try {
    try {
      await handle.writeFile(body, 'utf8');
      await handle.sync();
    } finally {
      await handle.close();
    }
    await rename(tmp, file);
    const dir = await open(path.dirname(file), 'r');
    try {
      await dir.sync();
    } finally {
      await dir.close();
    }
  } finally {
    await unlink(tmp).catch(() => undefined);
  }
}
export class PlanFiles {
  private active = 0;
  constructor(
    private readonly root: string,
    private readonly db: Sql
  ) {}
  async initialize() {
    if (!path.isAbsolute(this.root) || process.platform === 'win32')
      throw new Error('Use a private volume in the local Linux container');
    await mkdir(this.root, { recursive: true, mode: 0o700 });
    const info = await lstat(this.root);
    if (!info.isDirectory() || !owner(info.uid, info.mode))
      throw new Error('Use a private directory for plan sign-in');
    // Terminated login attempts cannot be resumed after a process restart.
    // Reclaim old unlinked private homes without opening any CLI files.
    await this.prune();
  }

  directory(account: string, id: string) {
    return path.join(this.root, 'codex-' + z.guid().parse(account) + '-' + z.guid().parse(id));
  }
  async create(account: string) {
    const id = randomUUID();
    await mkdir(this.directory(account, id), { mode: 0o700 });
    return id;
  }
  async discard(account: string, id: string) {
    const directory = this.directory(account, id);
    try {
      const info = await lstat(directory);
      if (!info.isDirectory() || !owner(info.uid, info.mode))
        throw new Error('Check profile ownership');
      await rm(directory, { recursive: true, force: true });
    } catch (error) {
      if (!absent(error)) throw error;
    }
  }
  async prune() {
    let deferred = false;
    for (const name of await readdir(this.root)) {
      const match = /^codex-([a-f0-9-]{36})-([a-f0-9-]{36})$/.exec(name);
      const account = match?.[1],
        id = match?.[2];
      if (
        !account ||
        !id ||
        !z.guid().safeParse(account).success ||
        !z.guid().safeParse(id).success
      )
        continue;
      try {
        const info = await lstat(this.directory(account, id));
        if (!info.isDirectory() || Date.now() - info.mtimeMs < 15 * 60_000) continue;
        await this.use(account, async (s) => {
          if (s.selected !== id) await this.discard(account, id);
        });
      } catch (error) {
        // A peer may be changing this profile or its state may be unreadable.
        // Never guess which home is selected. A later sweep can retry it.
        if (!absent(error)) deferred = true;
      }
    }
    if (deferred)
      process.stderr.write(
        'Local profile cleanup deferred. Check private storage if this persists.\n'
      );
  }
  // Serialize login and account changes across processes sharing the plan volume.
  // No network inference runs under a lock. Session and refresh requests are bounded.
  private async lock<T>(key: string, mode: ProfileLock, run: () => Promise<T>): Promise<T> {
    if (this.active >= 3) throw new PanoptesError('conflict', 'local sign-in is busy');
    this.active++;
    try {
      const out = await this.db.begin(async (tx) => {
        const [row] =
          await tx`select pg_try_advisory_xact_lock(hashtextextended('plan-state.'||${key}::text,73)) as ok`;
        if (!row?.ok) {
          // A status read can arrive just as a failed draft saves its hold.
          // Wait briefly for that transaction. Never queue a user change,
          // provider refresh or new claim behind another profile operation.
          if (mode !== 'status') throw new PanoptesError('conflict', 'local sign-in is busy');
          await tx`set local lock_timeout='750ms'`;
          try {
            await tx`select pg_advisory_xact_lock(hashtextextended('plan-state.'||${key}::text,73))`;
          } catch (error) {
            if (error instanceof Error && 'code' in error && error.code === '55P03')
              throw new PanoptesError('conflict', 'local sign-in is busy');
            throw error;
          }
        }
        return { data: await run() };
      });
      return out.data;
    } finally {
      this.active--;
    }
  }
  async accounts() {
    return (await readdir(this.root))
      .filter((x) => x.endsWith('.local'))
      .map((x) => x.slice(0, -6))
      .filter((x) => z.guid().safeParse(x).success);
  }
  private async holds(id: string, create: boolean) {
    const dir = path.join(this.root, id + '.holds');
    if (create) await mkdir(dir, { recursive: true, mode: 0o700 });
    try {
      const info = await lstat(dir);
      if (!info.isDirectory() || !owner(info.uid, info.mode))
        throw new Error('Check local storage');
      return dir;
    } catch (error) {
      if (!create && absent(error)) return null;
      throw error;
    }
  }
  async defer(account: string, update: DeferredProblem) {
    // A status read can already hold the profile lock. Never replace a record
    // that another reader is about to acknowledge.
    const dir = await this.holds(z.guid().parse(account), true);
    if (!dir) throw new Error('Check local storage');
    await write(
      path.join(dir, randomUUID() + '.hold'),
      JSON.stringify(deferredProblem.parse(update))
    );
  }
  async use<T>(
    account: string,
    fn: (content: State) => Promise<T>,
    recover?: (state: State, update: DeferredProblem) => Promise<void>,
    mode: ProfileLock = 'immediate'
  ) {
    const id = z.guid().parse(account);
    return this.lock(id, mode, async () => {
      const file = path.join(this.root, id + '.local');
      let current = blank();
      try {
        current = state.parse(JSON.parse(await read(file)));
      } catch (e) {
        if (!absent(e)) throw e;
      }
      let before = JSON.stringify(current);
      const dir = recover && (await this.holds(id, false));
      if (dir && recover) {
        const updates = [];
        for (const name of await readdir(dir)) {
          if (!name.endsWith('.hold')) continue;
          const source = path.join(dir, name);
          updates.push({ source, update: deferredProblem.parse(JSON.parse(await read(source))) });
        }
        for (const { update } of updates.sort((a, b) => a.update.retryAt - b.update.retryAt)) {
          await recover(current, update);
        }
        // Finish recovery before the callback can claim another attempt.
        // A failed write leaves the status intact for the next reader.
        const restored = JSON.stringify(state.parse(current));
        if (restored !== before) await write(file, restored);
        before = restored;
        for (const { source } of updates) await unlink(source);
      }
      const answer = await fn(current);
      const after = JSON.stringify(state.parse(current));
      if (after !== before) await write(file, after);
      return answer;
    });
  }
}

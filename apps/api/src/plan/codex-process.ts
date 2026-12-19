import { spawn } from 'node:child_process';
import { lstat, mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { delimiter, isAbsolute, join } from 'node:path';
import { casePrivacyFlags, caseToolRestrictions } from '@panoptes/core';
import { PlanError } from './errors.js';

const accountArgs = [
  ...casePrivacyFlags,
  '-c',
  'forced_login_method="chatgpt"',
  '-c',
  'cli_auth_credentials_store="file"',
];
type Draft = { model: string; schema: string; prompt: string };

function execArgs(model: string, schema: string) {
  return [
    'exec',
    '--ignore-user-config',
    '--ephemeral',
    '--skip-git-repo-check',
    '--sandbox',
    'read-only',
    '--color',
    'never',
    '--json',
    '--model',
    model,
    ...accountArgs,
    '-c',
    'approval_policy="never"',
    '-c',
    'web_search="disabled"',
    '-c',
    'project_doc_max_bytes=0',
    ...caseToolRestrictions,
    '--output-schema',
    schema,
    '-',
  ];
}

// A fresh directory and process per operation. Only Codex manages its sign-in
// material. In particular we do not inherit the desk's database or API keys.
export async function startCodex(home: string, signal: AbortSignal, draft?: Draft) {
  if (signal.aborted) throw new PlanError('cancelled');
  const path = process.env.PATH?.split(delimiter).filter(isAbsolute).join(delimiter);
  if (!path) throw new PlanError('unavailable');
  let directory: string | undefined;
  try {
    const stat = isAbsolute(home) && (await lstat(home));
    if (
      !stat ||
      !stat.isDirectory() ||
      (stat.mode & 0o077) !== 0 ||
      (process.getuid && process.getuid() !== stat.uid)
    )
      throw new PlanError('storage');
    const profile = await realpath(home);
    directory = await mkdtemp(join(tmpdir(), 'desk-codex-'));
    const schema = join(directory, 'brief.json');
    if (draft) await writeFile(schema, draft.schema, { mode: 0o600, flag: 'wx' });
    if (signal.aborted) throw new PlanError('cancelled');
    const args = draft ? execArgs(draft.model, schema) : ['app-server', '--stdio', ...accountArgs];
    return launch(directory, profile, path, args, signal, draft?.prompt);
  } catch (error) {
    if (directory) await rm(directory, { recursive: true, force: true }).catch(() => undefined);
    throw error instanceof PlanError ? error : new PlanError('storage');
  }
}
export type CodexProcess = Awaited<ReturnType<typeof startCodex>>;

function launch(
  cwd: string,
  profile: string,
  path: string,
  args: string[],
  signal: AbortSignal,
  prompt?: string
) {
  // The npm launcher can have a native child of its own. A private POSIX
  // process group lets cancellation terminate both without touching a peer.
  const detached = process.platform !== 'win32';
  const child = spawn('codex', args, {
    cwd,
    detached,
    windowsHide: true,
    env: { PATH: path, HOME: profile, CODEX_HOME: profile },
    stdio: ['pipe', 'pipe', 'ignore'],
  });
  let failure: PlanError | undefined;
  let ended = false;
  const closed = new Promise<number | null>((resolve) => {
    child.once('error', () => {
      failure ??= new PlanError('unavailable');
    });
    child.once('close', (code) => {
      ended = true;
      resolve(code);
    });
  });
  function kill() {
    if (ended || !child.pid) return;
    try {
      if (detached) process.kill(-child.pid, 'SIGKILL');
      else child.kill('SIGKILL');
    } catch {
      child.kill('SIGKILL');
    }
  }
  function fail(error: PlanError) {
    failure ??= error;
    kill();
  }
  const abort = () => fail(new PlanError('cancelled'));
  signal.addEventListener('abort', abort, { once: true });
  child.stdin.on('error', () => fail(new PlanError('unavailable')));
  let timer = setTimeout(() => fail(new PlanError('network')), prompt ? 150_000 : 25_000);

  if (prompt) child.stdin.end(prompt, 'utf8');
  const stream = child.stdout[Symbol.asyncIterator]();
  const decode = new TextDecoder('utf8', { fatal: true });
  const maximum = prompt ? 512_000 : 2_097_152;
  let total = 0;
  let lines = 0;
  let pending = '';
  function check() {
    if (failure) throw failure;
    if (signal.aborted) throw new PlanError('cancelled');
  }
  async function next(): Promise<unknown> {
    for (;;) {
      check();
      const newline = pending.indexOf('\n');
      if (newline !== -1) {
        if (++lines > 512) throw new PlanError('validation');
        const frame = pending.slice(0, newline);
        pending = pending.slice(newline + 1);
        try {
          return JSON.parse(frame) as unknown;
        } catch {
          throw new PlanError('validation');
        }
      }
      const chunk = await stream.next().catch(() => {
        throw failure ?? new PlanError('unavailable');
      });
      check();
      if (chunk.done) {
        const code = await closed;
        check();
        if (code !== 0 || !prompt) throw new PlanError('unavailable');
        try {
          pending += decode.decode();
        } catch {
          throw new PlanError('validation');
        }
        if (pending) throw new PlanError('validation');
        return undefined;
      }
      if (!Buffer.isBuffer(chunk.value) || (total += chunk.value.length) > maximum)
        throw new PlanError('validation');
      try {
        pending += decode.decode(chunk.value, { stream: true });
      } catch {
        throw new PlanError('validation');
      }
    }
  }
  return {
    profile,
    next,
    waitForLogin() {
      check();
      clearTimeout(timer);
      timer = setTimeout(() => fail(new PlanError('expired')), 10 * 60_000);
    },
    send(request: object) {
      check();
      if (ended || !child.stdin.writable) throw new PlanError('unavailable');
      child.stdin.write(JSON.stringify(request) + '\n');
    },
    async close() {
      clearTimeout(timer);
      signal.removeEventListener('abort', abort);
      child.stdin.end();
      // A terminal response can be followed by additional notifications. A
      // paused stream with unread data can keep ChildProcess.close pending
      // even after the process exits. Drain or release it during shutdown.
      child.stdout.resume();
      const force = setTimeout(() => {
        child.stdout.destroy();
        kill();
      }, 300);
      await closed;
      clearTimeout(force);
      try {
        await rm(cwd, { recursive: true, force: true });
      } catch {
        throw new PlanError('storage');
      }
    },
  };
}

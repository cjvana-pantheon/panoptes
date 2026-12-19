// Local-only Codex app-server client. We request rate windows without any account
// identity, credentials, usage history or third-party connection details.
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { z } from 'zod';
import { codexAllowance } from '@panoptes/core';

export function codexEnvironment(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const safe: NodeJS.ProcessEnv = {};
  for (const key of [
    'HOME',
    'PATH',
    'USER',
    'LOGNAME',
    'TMPDIR',
    'LANG',
    'LC_ALL',
    'SystemRoot',
    'APPDATA',
    'USERPROFILE',
    'CODEX_HOME',
    'DISPLAY',
    'WAYLAND_DISPLAY',
    'XDG_RUNTIME_DIR',
    'DBUS_SESSION_BUS_ADDRESS',
  ])
    if (env[key]) safe[key] = env[key];
  return safe;
}

/** The npm launcher may keep a native child with the same standard streams.
 * Give each invocation its own process group on macOS and Linux, including
 * read-only login and allowance checks. Never signal the caller's group. */
export function launchPairedCodex(cwd: string, args: string[]) {
  const grouped = process.platform !== 'win32';
  const child = spawn('codex', args, {
    cwd,
    env: codexEnvironment(process.env),
    detached: grouped,
    shell: false,
    windowsHide: true,
    stdio: 'pipe',
  });
  let closed = false;
  let stopped = false;
  child.once('close', () => {
    closed = true;
  });
  function terminate() {
    if (closed || stopped) return;
    stopped = true;
    if (child.pid && grouped) {
      try {
        process.kill(-child.pid, 'SIGKILL');
      } catch {
        // If the group is already gone, the launcher can still be closing.
        child.kill('SIGKILL');
      }
    } else if (child.pid) {
      child.kill('SIGKILL');
    }
    // A launcher failure must not leave the caller waiting for inherited pipes.
    child.stdin.destroy();
    child.stdout.destroy();
    child.stderr.destroy();
  }
  return { child, terminate };
}

export function remainingPercent(value: unknown): number | null {
  return codexAllowance.parse(value);
}

export function canStart(reserve: number, remaining: number | null): boolean {
  return remaining !== null && remaining > reserve;
}

export function localQuota(cwd: string, signal: AbortSignal) {
  return new Promise<number | null>((resolve, reject) => {
    const { child, terminate } = launchPairedCodex(cwd, [
      'app-server',
      '--stdio',
      '-c',
      'forced_login_method="chatgpt"',
    ]);
    child.stderr.resume();
    child.stdout.on('error', () => stop());
    child.stderr.on('error', () => stop());
    const input = createInterface({ input: child.stdout });
    let done = false;
    const close = (value?: number | null) => {
      if (done) return;
      done = true;
      input.close();
      clearTimeout(timer);
      signal.removeEventListener('abort', stop);
      child.stdin.end();
      if (value === undefined) terminate();
      else {
        // Let the server flush on EOF, with a short limit for a stuck launcher.
        const force = setTimeout(terminate, 300);
        child.once('close', () => clearTimeout(force));
      }
      if (value === undefined) reject(new Error('Codex limits unavailable'));
      else resolve(value);
    };
    const stop = () => close();
    input.on('error', stop);
    const timer = setTimeout(stop, 15000);
    signal.addEventListener('abort', stop, { once: true });
    child.stdin.on('error', stop);
    child.once('error', stop);
    child.once('close', stop);
    if (signal.aborted) {
      stop();
      return;
    }
    const send = (payload: object) => child.stdin.write(JSON.stringify(payload) + '\n');
    input.on('line', (line) => {
      if (done) return;
      try {
        const msg = z
          .object({ id: z.unknown(), error: z.unknown(), result: z.unknown() })
          .partial()
          .parse(JSON.parse(line));
        if (msg.id === 0) {
          if (msg.error || !msg.result) return stop();
          send({ method: 'initialized', params: {} });
          send({ method: 'account/rateLimits/read', id: 1 });
        } else if (msg.id === 1) {
          if (msg.error) return stop();
          close(remainingPercent(msg.result));
        }
      } catch {
        stop();
      }
    });
    send({
      method: 'initialize',
      id: 0,
      params: {
        clientInfo: { name: 'panoptes', title: 'Panoptes', version: '1.0.0' },
      },
    });
  });
}

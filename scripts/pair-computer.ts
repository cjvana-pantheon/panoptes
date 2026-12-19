// The browser receives the public verifier, never the local bearer credential.
// A single-use loopback return address lets the normal ChatGPT browser login
// begin only after a user confirms the fingerprint on a signed-in site.
import { spawn } from 'node:child_process';
import { createHash, randomBytes, randomInt } from 'node:crypto';
import { lstat, mkdir, rename, unlink, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { homedir } from 'node:os';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { z } from 'zod';
import { codexEnvironment } from './codex-client.js';

export interface PairingOrigins {
  api: string;
  browser: string;
}

export const limitsSchema = z.object({
  available: z.boolean(),
  revision: z.int().positive(),
  reserve_percent: z.int().min(0).max(95),
});
const syncReply = z.object({ result: limitsSchema });
const healthReply = z.object({
  ok: z.literal(true),
  client_for: z.string(),
  migrations: z.array(z.string().min(1)).min(1),
});

async function checkForward(api: string, browser: string, signal: AbortSignal) {
  const res = await fetch(api + '/healthz', {
    redirect: 'error',
    signal: AbortSignal.any([signal, AbortSignal.timeout(5000)]),
  }).catch(() => null);
  if (res?.status !== 200) {
    await res?.body?.cancel();
    throw new Error('Private desk unavailable');
  }
  const health = healthReply.safeParse(await res.json().catch(() => null));
  if (!health.success || health.data.client_for !== browser)
    throw new Error('Private desk unavailable');
}

async function confirmGrant(api: string, secret: string, forwarded: boolean, signal: AbortSignal) {
  const deadline = AbortSignal.any([signal, AbortSignal.timeout(15000)]);
  // A confirmation can replace the previous grant. Retry only the status
  // update if the private connection briefly drops after browser approval.
  const attempts = forwarded ? 3 : 1;
  for (let attempt = 0; attempt < attempts; attempt++) {
    if (attempt) await delay(1000 * attempt, undefined, { signal: deadline });
    const res = await fetch(api + '/api/v1/capabilities/investigator.sync', {
      method: 'POST',
      redirect: 'manual',
      signal: forwarded ? AbortSignal.any([deadline, AbortSignal.timeout(5000)]) : deadline,
      headers: { authorization: 'Bearer ' + secret, 'content-type': 'application/json' },
      body: JSON.stringify({ state: 'connecting' }),
    }).catch(() => null);
    if (!res) continue;
    if (res.status !== 200) {
      await res.body?.cancel().catch(() => {});
      if ([408, 500, 502, 503, 504].includes(res.status)) continue;
      throw new Error('connection refused');
    }
    let reply: unknown;
    try {
      reply = await res.json();
    } catch (error) {
      // A truncated transfer can recover. A complete but invalid reply cannot.
      if (!(error instanceof SyntaxError)) continue;
      reply = null;
    }
    if (!syncReply.safeParse(reply).success) throw new Error('Invalid pairing reply');
    deadline.throwIfAborted();
    return;
  }
  throw new Error('Pairing unavailable');
}

export function devicePath(
  target: string | PairingOrigins,
  directory = process.env.PANOPTES_INVESTIGATOR_DIR || path.join(homedir(), '.config', 'panoptes')
) {
  if (!path.isAbsolute(directory))
    throw new Error('Use an absolute path for the private investigator directory');
  // Keep every existing single-origin grant in place. On a forwarded desk,
  // changing either endpoint requires a separate pairing.
  const key =
    typeof target === 'string'
      ? target
      : target.api === target.browser
        ? target.api
        : JSON.stringify([target.api, target.browser]);
  const id = createHash('sha256').update(key).digest('hex').slice(0, 24);
  return path.join(directory, id + '.local');
}
export function createGrant() {
  const letters = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  const string = (size: number) =>
    Array.from({ length: size }, () => letters.charAt(randomInt(letters.length))).join('');
  const prefix = string(8);
  const secret = 'panoptes_' + prefix + '_' + string(32);
  const fingerprint = createHash('sha256').update(secret).digest('hex');
  const code = createHash('sha256').update(fingerprint).digest('hex').slice(0, 6).toUpperCase();
  return { prefix, secret, fingerprint, code };
}

export function openPage(address: string) {
  const cmd =
    process.platform === 'darwin'
      ? 'open'
      : process.platform === 'win32'
        ? 'rundll32.exe'
        : 'xdg-open';
  const args = process.platform === 'win32' ? ['url.dll,FileProtocolHandler', address] : [address];
  const child = spawn(cmd, args, {
    shell: false,
    stdio: 'ignore',
    env: codexEnvironment(process.env),
  });
  return new Promise<void>((resolve, reject) => {
    child.on('error', reject);
    child.on('exit', (code) => {
      if (code === 0) resolve();
      else reject(new Error('browser unavailable'));
    });
  });
}

export async function pairComputer(
  target: string | PairingOrigins,
  signal: AbortSignal,
  launch = openPage,
  directory?: string
) {
  const { api, browser } = typeof target === 'string' ? { api: target, browser: target } : target;
  if (api !== browser) await checkForward(api, browser, signal);
  const { secret, prefix, fingerprint, code } = createGrant();
  const file = devicePath(target, directory);
  const temp = file + '.' + randomBytes(10).toString('hex');
  await mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
  const info = await lstat(path.dirname(file));
  if (
    !info.isDirectory() ||
    (process.getuid && ((info.mode & 0o077) !== 0 || info.uid !== process.getuid()))
  )
    throw new Error('Choose an owner-only investigator directory');
  await writeFile(temp, secret, { mode: 0o600, flag: 'wx' });
  try {
    await new Promise<void>((resolve, reject) => {
      let active = true;
      const listener = createServer((req, res) => {
        const addr = listener.address();
        if (
          !active ||
          !addr ||
          typeof addr === 'string' ||
          req.method !== 'GET' ||
          req.headers.host !== '127.0.0.1:' + addr.port ||
          req.url !== '/connected/' + fingerprint
        ) {
          res.writeHead(404);
          res.end();
          return;
        }
        res.writeHead(303, {
          'Cache-Control': 'no-store',
          'Referrer-Policy': 'no-referrer',
          Location: browser + '/investigations',
        });
        res.end();
        finish(true);
      });
      function finish(success: boolean) {
        if (!active) return;
        active = false;
        clearTimeout(timer);
        signal.removeEventListener('abort', cancel);
        listener.close();
        listener.closeIdleConnections();
        if (success) resolve();
        else reject(new Error('Pairing expired or cancelled'));
      }
      const cancel = () => finish(false);
      const timer = setTimeout(cancel, 300000);
      signal.addEventListener('abort', cancel, { once: true });
      listener.on('error', cancel);
      if (signal.aborted) return cancel();
      listener.listen(0, '127.0.0.1', () => {
        const addr = listener.address();
        if (!addr || typeof addr === 'string') return cancel();
        // This is a public comparison label, not a credential. The secret never enters the browser.
        console.log('Match this computer in the browser. Confirmation label', code);
        void launch(
          browser + '/investigations#connect=' + [fingerprint, prefix, addr.port].join('.')
        ).catch(cancel);
      });
    });
    await confirmGrant(api, secret, api !== browser, signal);
    await rename(temp, file);
    return file;
  } finally {
    await unlink(temp).catch(() => {});
  }
}

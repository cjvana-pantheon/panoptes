// Runs a workstation program that prints a gateway key. The program gets no other credential of
// this shell, has to belong to the operator, and can't outlive its time limit.
import { spawn } from 'node:child_process';
import { constants } from 'node:fs';
import { access, realpath, stat } from 'node:fs/promises';
import { isValidGatewayBearer } from '@panoptes/models';
import { codexEnvironment } from './codex-client.js';

const TIMEOUT_MS = 30_000;
const MAX_OUTPUT_BYTES = 8_192;
const CACHE_MS = 60_000;
/** Where cloud clients keep their own sign-in. These are paths, not credentials. */
const POINTERS = [
  'XDG_CONFIG_HOME',
  'CLOUDSDK_CONFIG',
  'GOOGLE_APPLICATION_CREDENTIALS',
  'SSL_CERT_FILE',
  'SSL_CERT_DIR',
] as const;

/** Why a helper gave no key. The message never holds the program's output. */
export class KeyHelperError extends Error {
  constructor(file: string, problem: string) {
    super(`The key helper ${file} ${problem}.`);
    this.name = 'KeyHelperError';
  }
}

const cache = new Map<string, { readonly key: string; readonly expiresAtMs: number }>();

/** The program behind `file`. A package manager installs a link, so the link's target is checked. */
async function trustedProgram(file: string): Promise<string> {
  const target = await realpath(file).catch(() => null);
  const info = target === null ? null : await stat(target).catch(() => null);
  if (target === null || !info?.isFile()) throw new KeyHelperError(file, 'is not a file');
  if (process.platform !== 'win32') {
    if ((info.mode & 0o022) !== 0) {
      throw new KeyHelperError(
        file,
        'can be changed by other users. Remove their write permission'
      );
    }
    if (info.uid !== 0 && info.uid !== process.getuid?.()) {
      throw new KeyHelperError(file, 'belongs to another user');
    }
  }
  await access(target, constants.X_OK).catch(() => {
    throw new KeyHelperError(file, 'is not executable');
  });
  return target;
}

export async function readKeyFromHelper(
  file: string,
  env: Readonly<NodeJS.ProcessEnv>,
  {
    signal,
    timeoutMs = TIMEOUT_MS,
  }: { readonly signal?: AbortSignal | undefined; readonly timeoutMs?: number } = {}
): Promise<string> {
  const cached = cache.get(file);
  if (cached && cached.expiresAtMs > Date.now()) return cached.key;
  const program = await trustedProgram(file);
  const childEnv = codexEnvironment({ ...env });
  delete childEnv.CODEX_HOME;
  for (const name of POINTERS) if (env[name]) childEnv[name] = env[name];

  const grouped = process.platform !== 'win32';
  const output = await new Promise<string>((resolve, reject) => {
    if (signal?.aborted) {
      reject(new KeyHelperError(file, 'was stopped'));
      return;
    }
    const child = spawn(program, [], {
      env: childEnv,
      // Its own process group, so a program that ignores SIGTERM or left children is still stopped.
      detached: grouped,
      shell: false,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    let text = '';
    let problem: string | null = null;
    const stop = (reason: string) => {
      problem ??= reason;
      if (child.pid === undefined) return;
      try {
        if (grouped) process.kill(-child.pid, 'SIGKILL');
        else child.kill('SIGKILL');
      } catch {
        child.kill('SIGKILL');
      }
      child.stdout.destroy();
    };
    const timer = setTimeout(
      () => stop(`did not finish within ${Math.ceil(timeoutMs / 1000)} seconds`),
      timeoutMs
    );
    const cancel = () => stop('was stopped');
    signal?.addEventListener('abort', cancel, { once: true });
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => {
      text += chunk;
      if (text.length > MAX_OUTPUT_BYTES) stop('printed too much');
    });
    child.stdout.on('error', () => undefined);
    const finish = () => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', cancel);
      if (problem !== null) reject(new KeyHelperError(file, problem));
      else resolve(text);
    };
    child.once('error', () => {
      problem ??= 'could not be started';
      finish();
    });
    child.once('close', (code) => {
      if (code !== 0) problem ??= `failed with exit code ${String(code)}`;
      finish();
    });
  });
  const key = output.trim();
  if (!isValidGatewayBearer(key)) throw new KeyHelperError(file, 'printed no usable key');
  cache.set(file, { key, expiresAtMs: Date.now() + CACHE_MS });
  return key;
}

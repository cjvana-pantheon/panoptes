// pnpm admin:create --email <email> --name <display name> [--out <file>] [--password-stdin | --password-file <file>]
// Also bundled into the desk container image at /opt/desk/api/bin/admin-create.js.
//
// Creates an admin account (or reuses the active admin account with that email) as the platform
// itself, optionally sets a local scrypt password (read from stdin or a restricted 0400/0600/0440
// file, never from argv), and/or writes a one-time sign-in URL to <file> with mode 600.
// It refuses to overwrite --out, never echoes passwords or sign-in URLs, and connects as the
// runtime role via PANOPTES_APP_DATABASE_URL.

import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
  readlinkSync,
  realpathSync,
} from 'node:fs';
import { type FileHandle, open, unlink } from 'node:fs/promises';
import path from 'node:path';
import type { Readable } from 'node:stream';
import { parseArgs } from 'node:util';
import { issueAdminAccount, validatePasswordPolicy } from '@panoptes/capabilities/bootstrap';
import { createDb } from '@panoptes/db';
import { isCommand } from './entrypoint.mjs';

export const DEFAULT_PUBLIC_URL = 'http://127.0.0.1:58080';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);
const MAX_PASSWORD_INPUT_BYTES = 1024;
const K8S_DATA_LINK_PATTERN = /^\.\.data\/([^/\\]+)$/;
const K8S_DATA_DIR_PATTERN = /^\.\.[0-9]{4}_[0-9]{2}_[0-9]{2}_[0-9]{2}_[0-9]{2}_[0-9]{2}\.[0-9]+$/;
const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

export interface AdminCreateOptions {
  email: string;
  name: string;
  /** An absolute path when issuing a one-time sign-in link. */
  out?: string;
  passwordStdin?: boolean;
  /** An absolute path to a 0400/0600/0440 password file. */
  passwordFile?: string;
  databaseUrl: string;
  publicUrl: string;
  /** Injectable stdin stream for tests; defaults to process.stdin. */
  stdin?: Readable;
  /** Injectable stderr writer for non-secret warnings; defaults to process.stderr. */
  stderr?: Pick<NodeJS.WriteStream, 'write'>;
}

/**
 * Returns an operator warning when PANOPTES_PUBLIC_URL uses plain HTTP on a non-loopback host,
 * where remote browsers drop Panoptes's Secure session cookie. Never includes secrets or tokens.
 */
export function publicUrlHttpWarning(publicUrl: string): string | null {
  let parsed: URL;
  try {
    parsed = new URL(publicUrl);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:') return null;
  const host = parsed.hostname.toLowerCase();
  if (!host || LOOPBACK_HOSTS.has(host)) return null;
  const displayOrigin = `${parsed.protocol}//${parsed.host}`;
  return (
    `admin:create: warning: PANOPTES_PUBLIC_URL (${displayOrigin}) uses plain HTTP on a non-loopback host. ` +
    `Remote browsers drop Secure session cookies over plain HTTP, so sign-in will not persist. ` +
    `Configure HTTPS (PANOPTES_PUBLIC_URL=https://...) behind a TLS reverse proxy, or use SSH loopback forwarding (http://127.0.0.1:<port>).`
  );
}

export interface AdminCreateResult {
  account_id: string;
  created: boolean;
  password_set: boolean;
  out?: string;
  updated_at?: Date;
}

type Env = Readonly<Record<string, string | undefined>>;

function setting(env: Env, name: string): string | undefined {
  const value = env[name];
  return value === undefined || value === '' ? undefined : value;
}

/**
 * The options from the command line and the environment. Relative paths are taken from the folder
 * pnpm was run in (INIT_CWD), not the repository root pnpm runs scripts from. Errors name what is
 * missing or wrong, never a credential value.
 */
export function parseAdminCreateArgs(argv: readonly string[], env: Env): AdminCreateOptions {
  const args = argv[0] === '--' ? argv.slice(1) : [...argv];
  const { values } = parseArgs({
    args,
    options: {
      email: { type: 'string' },
      name: { type: 'string' },
      out: { type: 'string' },
      'password-stdin': { type: 'boolean' },
      'password-file': { type: 'string' },
    },
    strict: true,
    allowPositionals: false,
  });
  const email = values.email;
  const name = values.name;
  const out = values.out;
  const passwordStdin = values['password-stdin'] === true;
  const passwordFile = values['password-file'];

  if (passwordStdin && passwordFile !== undefined) {
    throw new Error('choose either --password-stdin or --password-file, not both');
  }
  if (
    email === undefined ||
    name === undefined ||
    (out === undefined && !passwordStdin && passwordFile === undefined)
  ) {
    throw new Error(
      'usage: admin-create --email <email> --name <name> [--out <file>] [--password-stdin | --password-file <file>]'
    );
  }
  if (out !== undefined && out.trim() === '') {
    throw new Error('--out must be a non-empty file path');
  }
  if (passwordFile !== undefined && passwordFile.trim() === '') {
    throw new Error('--password-file must be a non-empty file path');
  }

  const databaseUrl = setting(env, 'PANOPTES_APP_DATABASE_URL');
  if (databaseUrl === undefined) {
    throw new Error('PANOPTES_APP_DATABASE_URL is not set');
  }
  const publicUrl = setting(env, 'PANOPTES_PUBLIC_URL') ?? DEFAULT_PUBLIC_URL;
  let parsed: URL;
  try {
    parsed = new URL(publicUrl);
  } catch {
    throw new Error('PANOPTES_PUBLIC_URL is not a URL');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('PANOPTES_PUBLIC_URL must be an http or https URL');
  }

  const baseDir = setting(env, 'INIT_CWD') ?? process.cwd();
  return {
    email,
    name,
    ...(out !== undefined && { out: path.resolve(baseDir, out) }),
    ...(passwordStdin && { passwordStdin: true }),
    ...(passwordFile !== undefined && { passwordFile: path.resolve(baseDir, passwordFile) }),
    databaseUrl,
    publicUrl,
  };
}

function decodePasswordBytes(raw: Buffer, sourceName: string): string {
  if (raw.byteLength === 0 || raw.byteLength > MAX_PASSWORD_INPUT_BYTES) {
    throw new Error(`${sourceName} must contain a password between 12 and 128 characters`);
  }
  let text: string;
  try {
    text = UTF8_DECODER.decode(raw);
  } catch {
    throw new Error(`${sourceName} is not valid UTF-8`);
  }
  return text.replace(/\r?\n$/, '');
}

/**
 * Reads a password from a restricted file (0400/0600/0440; rejects world-readable and
 * group-writable files and arbitrary symlinks while permitting Kubernetes Secret `..data/` links).
 */
export function readPasswordFile(filePath: string): string {
  if (!filePath || filePath.includes('\0') || !path.isAbsolute(filePath)) {
    throw new Error('--password-file must be a valid path');
  }
  let fd: number | undefined;
  try {
    try {
      fd = openSync(filePath, constants.O_RDONLY | constants.O_NOFOLLOW);
    } catch (openError) {
      const code = (openError as NodeJS.ErrnoException | undefined)?.code;
      if (code !== 'ELOOP' && code !== 'EMLINK') throw openError;
      const linkStat = lstatSync(filePath);
      if (!linkStat.isSymbolicLink()) throw openError;
      const linkTarget = readlinkSync(filePath);
      const match = K8S_DATA_LINK_PATTERN.exec(linkTarget);
      const keyName = match?.[1];
      if (!keyName || keyName === '.' || keyName === '..') throw openError;
      const dir = path.dirname(filePath);
      const dataLink = path.join(dir, '..data');
      const dataStat = lstatSync(dataLink);
      let targetDir: string;
      if (dataStat.isSymbolicLink()) {
        const dataTarget = readlinkSync(dataLink);
        if (dataTarget === '..' || !K8S_DATA_DIR_PATTERN.test(dataTarget)) throw openError;
        targetDir = path.join(dir, dataTarget);
      } else if (dataStat.isDirectory()) {
        targetDir = dataLink;
      } else {
        throw openError;
      }
      const candidate = path.join(targetDir, keyName);
      const realDir = realpathSync(dir);
      const realCandidate = realpathSync(candidate);
      const rel = path.relative(realDir, realCandidate);
      if (path.isAbsolute(rel) || rel === '' || rel === '..' || rel.startsWith('..' + path.sep)) {
        throw openError;
      }
      fd = openSync(candidate, constants.O_RDONLY | constants.O_NOFOLLOW);
    }
    const stats = fstatSync(fd);
    if (!stats.isFile()) {
      throw new Error('--password-file must be a regular file');
    }
    if (process.platform !== 'win32' && (stats.mode & 0o027) !== 0) {
      throw new Error(
        '--password-file must not be world-readable or group-writable (use mode 0400 or 0600)'
      );
    }
    if (stats.size === 0 || stats.size > MAX_PASSWORD_INPUT_BYTES) {
      throw new Error('--password-file size is out of bounds');
    }
    const raw = readFileSync(fd);
    return decodePasswordBytes(raw, '--password-file');
  } catch (error) {
    if (error instanceof Error && error.message.startsWith('--password-file')) {
      throw error;
    }
    throw new Error('--password-file could not be read', { cause: error });
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close errors.
      }
    }
  }
}

/**
 * Reads a password from stdin and finishes immediately on the first newline (`\n` / `\r\n`) or EOF
 * so interactive or non-closing streams exit without waiting for Ctrl+D.
 */
export async function readPasswordFromStream(stream: Readable): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    const cleanup = () => {
      stream.off('data', onData);
      stream.off('end', onEnd);
      stream.off('close', onClose);
      stream.off('error', onError);
    };

    const stopStream = () => {
      try {
        stream.pause();
      } catch {
        // Ignore pause errors on custom streams.
      }
      const unref = (stream as { unref?: () => void }).unref;
      if (typeof unref === 'function') {
        try {
          unref.call(stream);
        } catch {
          // Ignore unref errors on custom streams.
        }
      }
    };

    const finishOk = (raw: Buffer) => {
      if (settled) return;
      settled = true;
      cleanup();
      stopStream();
      try {
        resolve(decodePasswordBytes(raw, '--password-stdin'));
      } catch (error) {
        reject(error instanceof Error ? error : new Error(String(error)));
      }
    };

    const finishErr = (error: unknown) => {
      if (settled) return;
      settled = true;
      cleanup();
      stopStream();
      reject(error instanceof Error ? error : new Error(String(error)));
    };

    const onData = (chunk: unknown) => {
      if (settled) return;
      const buf =
        typeof chunk === 'string'
          ? Buffer.from(chunk, 'utf8')
          : Buffer.isBuffer(chunk)
            ? chunk
            : Buffer.from(chunk as Uint8Array);
      const newlineIndex = buf.indexOf(0x0a);
      const slice = newlineIndex >= 0 ? buf.subarray(0, newlineIndex + 1) : buf;
      total += slice.byteLength;
      if (total > MAX_PASSWORD_INPUT_BYTES) {
        finishErr(new Error('--password-stdin input exceeds maximum length'));
        return;
      }
      chunks.push(slice);
      if (newlineIndex >= 0) {
        finishOk(Buffer.concat(chunks, total));
      }
    };

    const onEnd = () => {
      finishOk(Buffer.concat(chunks, total));
    };

    const onClose = () => {
      if (!settled) {
        finishOk(Buffer.concat(chunks, total));
      }
    };

    const onError = (error: Error) => {
      finishErr(error);
    };

    stream.on('data', onData);
    stream.on('end', onEnd);
    stream.on('close', onClose);
    stream.on('error', onError);
    stream.resume();
  });
}

/**
 * Creates or reuses an active admin account, optionally sets its local password, and optionally
 * writes a one-time sign-in URL to `options.out` (mode 600, refusing to overwrite existing files).
 */
export async function adminCreate(options: AdminCreateOptions): Promise<AdminCreateResult> {
  if (options.passwordStdin && options.passwordFile !== undefined) {
    throw new Error('choose either --password-stdin or --password-file, not both');
  }
  if (options.out === undefined && !options.passwordStdin && options.passwordFile === undefined) {
    throw new Error('provide --out, --password-stdin, or --password-file');
  }

  let password: string | undefined;
  if (options.passwordFile !== undefined) {
    password = readPasswordFile(options.passwordFile);
  } else if (options.passwordStdin) {
    password = await readPasswordFromStream(options.stdin ?? process.stdin);
  }
  if (password !== undefined) {
    validatePasswordPolicy(password);
  }

  let file: FileHandle | undefined;
  if (options.out !== undefined) {
    try {
      // wx: create, and fail if the file exists. The mode applies as the file is made.
      file = await open(options.out, 'wx', 0o600);
    } catch (error) {
      if (error instanceof Error && 'code' in error && error.code === 'EEXIST') {
        throw new Error(
          `${options.out} already exists; pass a fresh unique filename (for example /tmp/first-<timestamp>.signin or /var/lib/panoptes/plan/signin-<timestamp>.url)`,
          { cause: error }
        );
      }
      throw error;
    }
  }

  const httpWarning = publicUrlHttpWarning(options.publicUrl);
  if (httpWarning !== null) {
    (options.stderr ?? process.stderr).write(`${httpWarning}\n`);
  }

  const db = createDb(options.databaseUrl);
  let written = false;
  try {
    if (file !== undefined) {
      // A umask can only take bits away; this makes the mode exactly 600 whatever it is.
      await file.chmod(0o600);
    }
    const issued = await issueAdminAccount(db, () => new Date(), {
      email: options.email,
      display_name: options.name,
      ...(password !== undefined && { password }),
      ...(options.out !== undefined && { issueSigninLink: true }),
    });
    if (file !== undefined && issued.signin_token !== undefined) {
      const link = new URL('/signin', options.publicUrl);
      link.searchParams.set('token', issued.signin_token);
      await file.writeFile(`${link.toString()}\n`, 'utf8');
      written = true;
    }
    return {
      account_id: issued.account_id,
      created: issued.created,
      password_set: issued.password_set,
      ...(options.out !== undefined && { out: options.out }),
      ...(issued.updated_at !== undefined && { updated_at: issued.updated_at }),
    };
  } finally {
    try {
      if (file !== undefined) {
        await file.close();
        if (!written && options.out !== undefined) await unlink(options.out);
      }
    } finally {
      await db.end({ timeout: 5 });
    }
  }
}

if (isCommand(import.meta)) {
  try {
    const options = parseAdminCreateArgs(process.argv.slice(2), process.env);
    const result = await adminCreate(options);
    if (result.password_set && result.out !== undefined) {
      process.stdout.write(
        `admin account ready for ${options.email} (local password set); sign-in link written to ${result.out}\n`
      );
    } else if (result.password_set) {
      process.stdout.write(`admin account ready for ${options.email} (local password set)\n`);
    } else if (result.out !== undefined) {
      process.stdout.write(`sign-in link written to ${result.out}\n`);
    }
  } catch (error) {
    // An error here names a file, a setting or a refusal; none holds the link or a credential.
    process.stderr.write(`admin:create: ${error instanceof Error ? error.message : 'failed'}\n`);
    process.exitCode = 1;
  }
}

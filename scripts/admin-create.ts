// pnpm admin:create --email <email> --name <display name> --out <file>
//
// Creates an admin account (or reuses the active admin account with that email) and a one-time
// sign-in link, as the platform itself, and writes the full sign-in URL to <file> with mode 600.
// It refuses to overwrite a file, and prints the file's path, never the URL. It connects as the
// runtime role, like the API: PANOPTES_APP_DATABASE_URL, from the environment or the root .env.
// PANOPTES_PUBLIC_URL (default http://127.0.0.1:58080) is where the link points.

import { type FileHandle, open, unlink } from 'node:fs/promises';
import path from 'node:path';
import { isCommand } from './entrypoint.mjs';
import { parseArgs } from 'node:util';
import { issueAdminSigninLink } from '@panoptes/capabilities/bootstrap';
import { createDb } from '@panoptes/db';

export const DEFAULT_PUBLIC_URL = 'http://127.0.0.1:58080';

export interface AdminCreateOptions {
  email: string;
  name: string;
  /** An absolute path. */
  out: string;
  databaseUrl: string;
  publicUrl: string;
}

type Env = Readonly<Record<string, string | undefined>>;

function setting(env: Env, name: string): string | undefined {
  const value = env[name];
  return value === undefined || value === '' ? undefined : value;
}

/**
 * The options from the command line and the environment. A relative --out is taken from the folder
 * pnpm was run in (INIT_CWD), not the repository root pnpm runs scripts from. Errors name what is
 * missing or wrong, never a value.
 */
export function parseAdminCreateArgs(argv: readonly string[], env: Env): AdminCreateOptions {
  const args = argv[0] === '--' ? argv.slice(1) : [...argv];
  const { values } = parseArgs({
    args,
    options: {
      email: { type: 'string' },
      name: { type: 'string' },
      out: { type: 'string' },
    },
    strict: true,
    allowPositionals: false,
  });
  const { email, name, out } = values;
  if (email === undefined || name === undefined || out === undefined) {
    throw new Error('usage: pnpm admin:create --email <email> --name <name> --out <file>');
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
  return {
    email,
    name,
    out: path.resolve(setting(env, 'INIT_CWD') ?? process.cwd(), out),
    databaseUrl,
    publicUrl,
  };
}

/**
 * Issues the link and writes its URL to `options.out`, which must not exist yet. The file is
 * created first, empty and mode 600, so a refusal to overwrite comes before anything is issued; if
 * issuing fails, the file is removed. Returns the file's path.
 */
export async function adminCreate(options: AdminCreateOptions): Promise<string> {
  let file: FileHandle;
  try {
    // wx: create, and fail if the file exists. The mode applies as the file is made.
    file = await open(options.out, 'wx', 0o600);
  } catch (error) {
    if (error instanceof Error && 'code' in error && error.code === 'EEXIST') {
      throw new Error(`${options.out} already exists; choose a new file`, { cause: error });
    }
    throw error;
  }
  const db = createDb(options.databaseUrl);
  let written = false;
  try {
    // A umask can only take bits away; this makes the mode exactly 600 whatever it is.
    await file.chmod(0o600);
    const issued = await issueAdminSigninLink(db, () => new Date(), {
      email: options.email,
      display_name: options.name,
    });
    const link = new URL('/signin', options.publicUrl);
    link.searchParams.set('token', issued.signin_token);
    await file.writeFile(`${link.toString()}\n`, 'utf8');
    written = true;
  } finally {
    try {
      await file.close();
      if (!written) await unlink(options.out);
    } finally {
      await db.end({ timeout: 5 });
    }
  }
  return options.out;
}

if (isCommand(import.meta)) {
  try {
    const written = await adminCreate(parseAdminCreateArgs(process.argv.slice(2), process.env));
    process.stdout.write(`sign-in link written to ${written}\n`);
  } catch (error) {
    // An error here names a file, a setting or a refusal; none holds the link or a credential.
    process.stderr.write(`admin:create: ${error instanceof Error ? error.message : 'failed'}\n`);
    process.exitCode = 1;
  }
}

import { createHash, createHmac, pbkdf2Sync, randomBytes } from 'node:crypto';
import type { Sql } from 'postgres';
import { migrate } from './migrate.js';

export const RUNTIME_ROLE = 'panoptes_app';
export const SCANNER_ROLE = 'panoptes_scanner';
export const RUNTIME_PASSWORD_PATTERN = /^[a-zA-Z0-9._~-]{16,128}$/;

function validate(value: string) {
  if (!RUNTIME_PASSWORD_PATTERN.test(value))
    throw new Error('Expected a URL-safe application password of 16 to 128 characters.');
}

// PostgreSQL accepts a SCRAM verifier directly. Keep the supplied password out of SQL.
function verifier(value: string): string {
  const salt = randomBytes(16);
  const rounds = 4096;
  const secret = pbkdf2Sync(value, salt, rounds, 32, 'sha256');
  const key = (label: string) => createHmac('sha256', secret).update(label).digest();
  const stored = createHash('sha256').update(key('Client Key')).digest('base64');
  const server = key('Server Key').toString('base64');
  return ['SCRAM-SHA-256', rounds + ':' + salt.toString('base64'), stored + ':' + server].join('$');
}

async function initializeRole(
  db: Sql,
  roleName: typeof RUNTIME_ROLE | typeof SCANNER_ROLE,
  value: string,
  onlyNew: boolean
): Promise<void> {
  validate(value);
  const lockKey = roleName === RUNTIME_ROLE ? 'application setup' : 'scanner setup';
  await db.begin(async (tx) => {
    await tx`select pg_advisory_xact_lock(hashtextextended(${lockKey},1))`;
    const [role] = await tx<
      { enabled: boolean }[]
    >`select rolcanlogin as enabled from pg_catalog.pg_roles r
      where rolname=${roleName} and not (rolsuper or rolcreatedb or rolcreaterole or rolreplication or rolbypassrls)
        and not exists(select 1 from pg_catalog.pg_auth_members m where m.member=r.oid)
        and not exists(select 1 from pg_catalog.pg_database d where d.datdba=r.oid and d.datname=current_database())`;
    if (!role)
      throw new Error(
        roleName === RUNTIME_ROLE
          ? 'Expected a limited application role'
          : 'Expected a limited scanner role'
      );
    if (role.enabled && onlyNew) return;
    // The generated value consists only of the protocol label, delimiters and base64.
    const encoded = verifier(value);
    if (!/^[A-Za-z0-9:+/$=-]+$/.test(encoded)) throw new Error('Unexpected verifier format');
    try {
      await tx.unsafe(`alter role ${roleName} login password '${encoded}'`);
    } catch {
      throw new Error(
        roleName === RUNTIME_ROLE
          ? 'Application role initialization failed'
          : 'Scanner role initialization failed'
      );
    }
  });
}

/** Test setup may initialize a new role but never rotates an existing login. */
export function initializeRuntime(db: Sql, value: string, onlyNew: boolean): Promise<void> {
  return initializeRole(db, RUNTIME_ROLE, value, onlyNew);
}

/** Enables login for the least-privilege scanner role when configured. */
export function initializeScanner(db: Sql, value: string, onlyNew: boolean): Promise<void> {
  return initializeRole(db, SCANNER_ROLE, value, onlyNew);
}

export async function prepareDatabase(
  db: Sql,
  value: string,
  scannerPassword?: string
): Promise<string[]> {
  validate(value);
  if (scannerPassword !== undefined) validate(scannerPassword);
  const files = await migrate(db);
  await initializeRuntime(db, value, false);
  if (scannerPassword !== undefined) await initializeScanner(db, scannerPassword, false);
  return files;
}

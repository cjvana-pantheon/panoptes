import { randomUUID } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { parseEnv } from 'node:util';
import { fileURLToPath } from 'node:url';
import type { Sql } from 'postgres';
import { createDb } from './client.js';
import { migrate } from './migrate.js';
import { initializeRuntime, initializeScanner, RUNTIME_ROLE, SCANNER_ROLE } from './runtime.js';

function setting(name: string): string {
  if (process.env[name]) return process.env[name];
  let dir = dirname(fileURLToPath(import.meta.url));
  while (!existsSync(join(dir, 'pnpm-workspace.yaml')) && dir !== dirname(dir)) dir = dirname(dir);
  const env = join(dir, '.env');
  if (existsSync(env)) {
    const value = parseEnv(readFileSync(env, 'utf8'))[name];
    if (value) return value;
  }
  throw new Error('Set ' + name + ' for local database tests');
}

export function testDatabaseUrl(): string {
  let url: URL;
  try {
    url = new URL(setting('DATABASE_URL'));
  } catch {
    throw new Error('Set DATABASE_URL to a local PostgreSQL test database');
  }
  if (
    !['postgres:', 'postgresql:'].includes(url.protocol) ||
    !['localhost', '127.0.0.1', '[::1]'].includes(url.hostname) ||
    [...url.searchParams.keys()].some(
      (key) => !['sslmode', 'connect_timeout', 'application_name'].includes(key)
    )
  ) {
    throw new Error('Database test helpers require a local PostgreSQL server');
  }
  return url.toString();
}
export const testRuntimePassword = (): string => setting('PANOPTES_APP_DB_PASSWORD');

type RuntimeFixture<T> = (app: Sql, owner: Sql, url: string) => Promise<T>;

async function withClient<T>(connection: string, use: (db: Sql) => Promise<T>): Promise<T> {
  const db = createDb(connection);
  try {
    return await use(db);
  } finally {
    await db.end({ timeout: 5 });
  }
}

// Connections and cleanup stay on the loopback server captured by the caller.
// Only a successful CREATE enters the block that can drop the generated name.
function withOwnedDatabase<T>(
  root: string,
  use: (connection: string, server: Sql, name: string) => Promise<T>,
  template?: string
): Promise<T> {
  return withClient(root, async (server) => {
    const name = 'desk_test_' + randomUUID().replaceAll('-', '');
    if (template)
      await server`create database ${server(name)} template ${server(template)}`.simple();
    else await server`create database ${server(name)}`.simple();
    try {
      if (template) {
        // PostgreSQL copies the schema and its grants, but not database-level
        // permissions. Match 0001_access.sql and 0064 before opening either client.
        await server`revoke temporary, create on database ${server(name)} from public, ${server(RUNTIME_ROLE)}, ${server(SCANNER_ROLE)}`.simple();
      }
      const url = new URL(root);
      url.pathname = '/' + name;
      return await use(url.toString(), server, name);
    } finally {
      await server`drop database ${server(name)} with (force)`.simple();
    }
  });
}

export async function withEmptyTestDb<T>(use: (db: Sql, url: string) => Promise<T>): Promise<T> {
  return withOwnedDatabase(testDatabaseUrl(), (url) => withClient(url, (owner) => use(owner, url)));
}

export function withTestDb<T>(use: (db: Sql) => Promise<T>): Promise<T> {
  return withEmptyTestDb(async (owner) => {
    await migrate(owner);
    return use(owner);
  });
}

function withRole<T>(
  connection: string,
  role: string,
  owner: Sql,
  value: string,
  use: RuntimeFixture<T>
) {
  const url = new URL(connection);
  url.username = role;
  url.password = value;
  return withClient(url.toString(), (client) => use(client, owner, url.toString()));
}

function withApp<T>(connection: string, owner: Sql, value: string, use: RuntimeFixture<T>) {
  return withRole(connection, RUNTIME_ROLE, owner, value, use);
}

export function withRuntimeTestDb<T>(use: RuntimeFixture<T>): Promise<T> {
  return withEmptyTestDb(async (owner, connection) => {
    const value = testRuntimePassword();
    await migrate(owner);
    await withClient(testDatabaseUrl(), (server) => initializeRuntime(server, value, true));
    return withApp(connection, owner, value, use);
  });
}

export function withScannerTestDb<T>(use: RuntimeFixture<T>): Promise<T> {
  return withEmptyTestDb(async (owner, connection) => {
    const value = testRuntimePassword();
    await migrate(owner);
    await withClient(testDatabaseUrl(), (server) => initializeScanner(server, value, true));
    return withRole(connection, SCANNER_ROLE, owner, value, use);
  });
}

/** Browser workers replay the release once. Every journey gets a new database,
 * an owner pool for setup and the normal restricted pool for the application. */
export async function withRuntimeTestDbTemplate<T>(
  use: (run: typeof withRuntimeTestDb, templateName: string) => Promise<T>
): Promise<T> {
  const root = testDatabaseUrl();
  const value = testRuntimePassword();
  return withOwnedDatabase(root, async (connection, server, template) => {
    await withClient(connection, (owner) => migrate(owner));
    await server`alter database ${server(template)} allow_connections false`.simple();
    await initializeRuntime(server, value, true);
    const run: typeof withRuntimeTestDb = (journey) =>
      withOwnedDatabase(
        root,
        (url) => withClient(url, (owner) => withApp(url, owner, value, journey)),
        template
      );
    return use(run, template);
  });
}

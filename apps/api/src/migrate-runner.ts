import {
  createDb as defaultCreateDb,
  prepareDatabase as defaultPrepareDatabase,
} from '@panoptes/db';
import type { Sql } from '@panoptes/db';
import { formatDiagnostic, isTransientDbError } from './error-tag.js';

export const MAX_MIGRATE_WAIT_SECONDS = 300;
const DEFAULT_RETRY_INTERVAL_MS = 2_000;

export function parseMigrateWaitSeconds(raw: string | undefined): number {
  if (raw === undefined) return 0;
  const trimmed = raw.trim();
  if (trimmed === '') return 0;
  if (!/^[0-9]{1,5}$/.test(trimmed)) {
    throw new Error('Invalid PANOPTES_MIGRATE_WAIT_SECONDS value.');
  }
  return Math.min(MAX_MIGRATE_WAIT_SECONDS, Number(trimmed));
}

export interface MigrateRunnerDeps {
  createDb?: (url: string) => Sql;
  prepareDatabase?: (
    db: Sql,
    runtimePassword: string,
    scannerPassword?: string
  ) => Promise<string[]>;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
  stdout?: (line: string) => void;
  stderr?: (line: string) => void;
  retryIntervalMs?: number;
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

export async function applyMigrations(
  env: Readonly<Record<string, string | undefined>>,
  deps: MigrateRunnerDeps = {}
): Promise<string[]> {
  const owner = env.DATABASE_URL;
  const runtimePassword = env.PANOPTES_APP_DB_PASSWORD;
  const scannerPassword = env.PANOPTES_SCANNER_DB_PASSWORD || undefined;
  if (!owner || !runtimePassword) throw new Error('Missing database setup.');

  const waitSeconds = parseMigrateWaitSeconds(env.PANOPTES_MIGRATE_WAIT_SECONDS);
  const createDb = deps.createDb ?? defaultCreateDb;
  const prepareDatabase = deps.prepareDatabase ?? defaultPrepareDatabase;
  const sleep = deps.sleep ?? defaultSleep;
  const now = deps.now ?? Date.now;
  const stdout = deps.stdout ?? ((line: string) => process.stdout.write(line));
  const stderr = deps.stderr ?? ((line: string) => process.stderr.write(line));
  const retryIntervalMs = deps.retryIntervalMs ?? DEFAULT_RETRY_INTERVAL_MS;
  const deadline = now() + waitSeconds * 1000;

  while (true) {
    const connection = createDb(owner);
    try {
      const files = await prepareDatabase(connection, runtimePassword, scannerPassword);
      stdout('Database ready. Applied ' + files.length + ' migrations.\n');
      return files;
    } catch (error) {
      const remaining = deadline - now();
      if (waitSeconds > 0 && isTransientDbError(error) && remaining > 0) {
        stderr(`Waiting for PostgreSQL (${formatDiagnostic(error)})...\n`);
        await sleep(Math.min(retryIntervalMs, remaining));
        continue;
      }
      throw error;
    } finally {
      await connection.end({ timeout: 5 }).catch(() => undefined);
    }
  }
}

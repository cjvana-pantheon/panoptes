import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Sql } from 'postgres';

export const MIGRATIONS_DIR = fileURLToPath(new URL('../migrations/', import.meta.url));

/** Require the installed history to be an exact prefix of the release. One transaction
 * covers the entire upgrade. A failed release leaves the previous schema and ledger intact. */
export async function migrate(db: Sql, directory = MIGRATIONS_DIR): Promise<string[]> {
  const names = (await readdir(directory, { withFileTypes: true }))
    .filter((file) => file.isFile() && file.name.endsWith('.sql'))
    .map((file) => file.name)
    .sort();
  if (!names.length) throw new Error('No database migrations found');
  const steps = await Promise.all(
    names.map(async (name) => {
      const sql = await readFile(join(directory, name), 'utf8');
      return { name, sql, digest: createHash('sha256').update(sql).digest('hex') };
    })
  );
  return db.begin(async (tx) => {
    await tx`select pg_advisory_xact_lock(hashtextextended('schema_migrations',1))`;
    await tx`create table if not exists public.schema_migrations(
      name text primary key, sha256 text not null, applied_at timestamptz not null default now())`;
    const history = await tx<{ name: string; sha256: string }[]>`
      select name,sha256 from public.schema_migrations order by name collate "C"`;
    for (const [i, row] of history.entries()) {
      const step = steps[i];
      if (!step || step.name !== row.name)
        throw new Error('Installed migration order differs from this release');
      if (row.sha256 !== step.digest)
        throw new Error('An installed migration changed: ' + step.name);
    }
    const applied: string[] = [];
    for (const step of steps.slice(history.length)) {
      try {
        // Only packaged migration files can provide SQL here. Caller input is never executed.
        await tx.unsafe(step.sql).simple();
        await tx`insert into public.schema_migrations(name,sha256) values(${step.name},${step.digest})`;
        applied.push(step.name);
      } catch (cause) {
        throw new Error('Failed to apply ' + step.name, { cause });
      }
    }
    return applied;
  });
}

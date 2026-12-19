import postgres, { type Options, type Sql } from 'postgres';

/** Preserve PostgreSQL bigint identifiers as strings and timestamps as Dates. */
export function createDb(url: string): Sql {
  return postgres(url, { onnotice: () => {} });
}

/** Direct client with caller-supplied connection and TLS options (used by read-only collectors). */
export function createPostgresClient(options: Options<Record<string, never>>): Sql {
  return postgres(options);
}

// A stand-in for the monitored PostgreSQL `security_monitor` schema: a table per view, shaped
// exactly like the view, and a login role that may read only that schema. The column lists are
// read from the synthetic generic reference migration (in fixtures) and checked against the
// collector's contract in @panoptes/core, so any drift fails loudly.

import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  type ExtraMonitorView,
  MONITOR_VIEWS,
  MONITOR_VIEW_SPECS,
  type MonitorView,
} from '@panoptes/core';

/** The synthetic generic reference migration defining the 25 core security_monitor views. */
export const MONITOR_MIGRATION_PATH = path.join(
  import.meta.dirname,
  'fixtures',
  'generic_security_monitor.sql'
);

/** All reference security_monitor migrations in replay order. */
export const MONITOR_MIGRATION_PATHS = [MONITOR_MIGRATION_PATH] as const;

/** Reads and concatenates the reference security_monitor migration(s). */
export function readMonitorMigrations(): string {
  return MONITOR_MIGRATION_PATHS.map((file) => readFileSync(file, 'utf8')).join('\n');
}

/** `sql` without its `--` comments (none of its string literals holds two dashes). */
function withoutComments(sql: string): string {
  let out = '';
  let inString = false;
  for (let i = 0; i < sql.length; i += 1) {
    const char = sql[i] ?? '';
    if (inString) {
      out += char;
      if (char === "'") inString = false;
      continue;
    }
    if (char === "'") {
      inString = true;
      out += char;
      continue;
    }
    if (char === '-' && sql[i + 1] === '-') {
      while (i < sql.length && sql[i] !== '\n') i += 1;
      out += '\n';
      continue;
    }
    out += char;
  }
  return out;
}

const WORD = /[A-Za-z_][A-Za-z0-9_]*/y;

/** The items of a select list starting at `start`, up to the FROM at its own level. */
function selectItems(sql: string, start: number): string[] {
  const items: string[] = [];
  let depth = 0;
  let cases = 0;
  let inString = false;
  let item = '';
  for (let i = start; i < sql.length; i += 1) {
    const char = sql[i] ?? '';
    if (inString) {
      item += char;
      if (char === "'") inString = false;
      continue;
    }
    if (char === "'") {
      inString = true;
      item += char;
      continue;
    }
    if (char === '(') depth += 1;
    if (char === ')') depth -= 1;
    if (depth === 0 && /[A-Za-z_]/.test(char) && !/[A-Za-z0-9_]/.test(sql[i - 1] ?? ' ')) {
      WORD.lastIndex = i;
      const word = WORD.exec(sql)?.[0] ?? '';
      const upper = word.toUpperCase();
      if (upper === 'FROM' && cases === 0) {
        items.push(item.trim());
        return items;
      }
      if (upper === 'CASE') cases += 1;
      if (upper === 'END') cases -= 1;
      item += word;
      i += word.length - 1;
      continue;
    }
    if (char === ',' && depth === 0 && cases === 0) {
      items.push(item.trim());
      item = '';
      continue;
    }
    item += char;
  }
  throw new Error('a select list has no FROM');
}

/** The output name of one select item: its alias, or the column it reads. */
function itemName(item: string): string {
  const alias = /\bAS\s+([A-Za-z_][A-Za-z0-9_]*)\s*$/i.exec(item);
  if (alias?.[1] !== undefined) return alias[1].toLowerCase();
  const bare = item.replace(/::[A-Za-z_][A-Za-z0-9_]*(\[\])?\s*$/, '').trim();
  const column = /([A-Za-z_][A-Za-z0-9_]*)$/.exec(bare);
  if (column?.[1] === undefined) throw new Error('a select item has no name');
  return column[1].toLowerCase();
}

/** Every `security_monitor` view the migration defines, with its output columns in order. */
export function readViewColumns(migration: string): Map<string, string[]> {
  const sql = withoutComments(migration);
  const views = new Map<string, string[]>();
  const pattern = /CREATE\s+OR\s+REPLACE\s+VIEW\s+security_monitor\.([a-z_]+)\s+AS\s+SELECT\s/gi;
  for (const match of sql.matchAll(pattern)) {
    const name = match[1];
    if (name === undefined) continue;
    views.set(name, selectItems(sql, match.index + match[0].length).map(itemName));
  }
  return views;
}

/** How the parsed views differ from the contract: one line per difference, none when they agree. */
export function contractDrift(parsed: ReadonlyMap<string, readonly string[]>): string[] {
  const drift: string[] = [];
  for (const view of MONITOR_VIEWS) {
    const expected = MONITOR_VIEW_SPECS[view].columns.map(([name]) => name);
    const found = parsed.get(view);
    if (found === undefined) drift.push(`${view}: not in the migration`);
    else if (found.join(',') !== expected.join(',')) {
      drift.push(
        `${view}: the migration has ${found.join(', ')}; the contract ${expected.join(', ')}`
      );
    }
  }
  for (const view of parsed.keys()) {
    if (!(MONITOR_VIEWS as readonly string[]).includes(view)) {
      drift.push(`${view}: in the migration, not in the contract`);
    }
  }
  return drift;
}

const ROLE_NAME = /^[a-z_][a-z0-9_]{0,62}$/;

/** A value as a SQL literal: text quoted, a date as ISO text, a text list as an array. */
export function sqlLiteral(value: unknown): string {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'number' || typeof value === 'bigint') return String(value);
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (value instanceof Date) return `'${value.toISOString()}'`;
  if (Array.isArray(value)) return `array[${value.map(sqlLiteral).join(', ')}]::text[]`;
  if (typeof value === 'string') return `'${value.replaceAll("'", "''")}'`;
  throw new Error('a value with no SQL literal form');
}

export interface StandInOptions {
  /** The migration text the column lists are read from. */
  migration: string;
  /** The login role made for the collector, and its password. */
  role: string;
  password: string;
  /** Core views left out, simulating a source that has not installed all views yet. */
  omit?: readonly MonitorView[];
  /** Additional config-driven extra views to create in the stand-in schema. */
  extraViews?: readonly ExtraMonitorView[];
}

/**
 * SQL that makes the stand-in: the security_monitor schema with a table per view (the contract's
 * types), and a login role that may use the schema and read its tables, with the read-only
 * default and statement timeout expected on a monitored database. Throws when the migration's
 * views differ from the contract.
 */
export function standInSchemaSql(options: StandInOptions): string {
  const drift = contractDrift(readViewColumns(options.migration));
  if (drift.length > 0) {
    throw new Error(
      `the security_monitor views differ from the collector contract: ${drift.join('; ')}`
    );
  }
  if (!ROLE_NAME.test(options.role)) throw new Error('the role name must be an identifier');
  const omit = new Set(options.omit ?? []);
  const lines = ['create schema if not exists security_monitor;'];
  for (const view of MONITOR_VIEWS) {
    if (omit.has(view)) continue;
    const columns = MONITOR_VIEW_SPECS[view].columns.map(([name, type]) => `${name} ${type}`);
    lines.push(`create table security_monitor.${view} (${columns.join(', ')});`);
  }
  for (const extra of options.extraViews ?? []) {
    const columns = extra.columns.map(([name, type]) => `${name} ${type}`);
    lines.push(`create table security_monitor.${extra.view} (${columns.join(', ')});`);
  }
  lines.push(
    `create role ${options.role} with login password ${sqlLiteral(options.password)};`,
    `alter role ${options.role} set default_transaction_read_only = on;`,
    `alter role ${options.role} set statement_timeout = '15s';`,
    `grant usage on schema security_monitor to ${options.role};`,
    `grant select on all tables in schema security_monitor to ${options.role};`
  );
  return lines.join('\n');
}

/** SQL that adds `rows` to the stand-in table of `view`; a column a row leaves out is null. */
export function insertSql(
  view: MonitorView | ExtraMonitorView,
  rows: readonly Record<string, unknown>[]
): string {
  if (rows.length === 0) return '';
  const name = typeof view === 'string' ? view : view.view;
  const specColumns = typeof view === 'string' ? MONITOR_VIEW_SPECS[view].columns : view.columns;
  const columns = specColumns.map(([col]) => col);
  const values = rows.map(
    (row) => `(${columns.map((column) => sqlLiteral(row[column])).join(', ')})`
  );
  return `insert into security_monitor.${name} (${columns.join(', ')}) values\n${values.join(',\n')};`;
}

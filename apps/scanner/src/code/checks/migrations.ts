// What one Supabase project's migrations leave behind, read once: the tables and views, their
// row-level security, columns and policies, who may use each table, view and function and with
// which privileges, what each function's body reads, writes and calls, and the storage buckets.
// The Supabase checks (platform.ts) judge this model, and the graph (graph/) is built from it.
//
// Statements are read in file-name order with comments, strings and bodies blanked (sql.ts), as the
// checks always read them. What is a heuristic:
// - privileges follow GRANT and REVOKE per role and privilege, and the defaults new objects get:
//   Supabase grants every new table in schema public to anon, authenticated and service_role, and
//   EXECUTE on every new function in public to the same three; Postgres grants EXECUTE on every new
//   function to PUBLIC (in any schema). ALTER DEFAULT PRIVILEGES changes those defaults for the
//   objects created after it, when it is for the migration role (no FOR ROLE, or postgres); one for
//   another role is counted, not followed. Access that comes from a default is marked inferred;
//   access from a GRANT is not. A function's access is kept per name, all overloads together, as
//   the grant checks keep it, and CREATE OR REPLACE of a signature that exists keeps its access.
// - a function body (the dollar-quoted text after AS) is read for INSERT INTO, UPDATE, DELETE FROM,
//   MERGE INTO and TRUNCATE (writes), FROM and JOIN (reads) and calls of known functions, by name;
//   unqualified names are taken as public. A body that runs dynamic SQL (EXECUTE) or that is not
//   dollar-quoted SQL or PL/pgSQL is counted as not understood; what it names statically still
//   counts. Everything read from a body is inferred.
// - a body checks its caller when it calls auth.uid(), auth.jwt(), auth.role() or auth.email(),
//   reads request.jwt settings, or calls a helper whose name says it checks access.

import { cutText } from '../../close.js';
import { type CatalogView, literalNames, runDoBlock } from './dynamic.js';
import {
  IDENT,
  QNAME,
  type Statement,
  blankLayout,
  identifier,
  qualifiedName,
  splitStatements,
  splitTopLevel,
} from './sql.js';

export interface Located {
  path: string;
  line: number;
}

/** Where something was read: the file, the line, and the statement with strings and bodies blanked. */
export interface Evidence extends Located {
  statement: string;
}

export interface TableState extends Located {
  rls: boolean;
  columns: string[];
  evidence: Evidence;
}

export interface ViewState extends Located {
  /** security_invoker = true: the view reads as its caller. Otherwise as its owner. */
  securityInvoker: boolean;
  /** The tables and views its query reads. */
  reads: string[];
  evidence: Evidence;
}

export type PolicyCommand = 'all' | 'select' | 'insert' | 'update' | 'delete';

export interface PolicyState extends Located {
  table: string;
  name: string;
  permissive: boolean;
  roles: string[];
  usingTrue: boolean;
  /** `with check (true)`. */
  checkTrue: boolean;
  command: PolicyCommand;
  evidence: Evidence;
}

/** The roles one table or function is granted to, and where it was first granted (the checks). */
export interface GrantState extends Located {
  roles: Set<string>;
}

/** One role's privileges on one object, and where they come from. */
export interface Access {
  privileges: Set<string>;
  /** True when the privileges come from a default, not a GRANT. */
  inferred: boolean;
  evidence: Evidence;
}

/** A name a function body uses, and where. */
export interface BodyRef {
  name: string;
  at: Evidence;
}

export interface FunctionState extends Located {
  name: string;
  args: string;
  definer: boolean;
  pinned: boolean;
  language: string;
  /** The return type's first word, lower case (`trigger` for a trigger function). */
  returns: string;
  evidence: Evidence;
  /** The body as written, and the file line it starts on; null when there is no dollar-quoted body. */
  body: string | null;
  bodyLine: number;
  writes: BodyRef[];
  reads: BodyRef[];
  calls: BodyRef[];
  /** Runs dynamic SQL (EXECUTE), or its body could not be read as SQL. */
  notUnderstood: boolean;
  callerCheck: boolean;
}

export interface BucketState extends Located {
  id: string;
  public: boolean;
  evidence: Evidence;
}

export interface MigrationModel {
  root: string;
  files: string[];
  /** Migration files the reader was given no text for. */
  unreadFiles: string[];
  tables: Map<string, TableState>;
  views: Map<string, ViewState>;
  policies: Map<string, PolicyState>;
  tableGrants: Map<string, GrantState>;
  functionGrants: Map<string, GrantState>;
  /** By `name(args)`. */
  functions: Map<string, FunctionState>;
  /** By table or view (`schema.name`), then role. */
  tableAccess: Map<string, Map<string, Access>>;
  /** By function name (all overloads), then role. */
  functionAccess: Map<string, Map<string, Access>>;
  buckets: Map<string, BucketState>;
  counts: {
    statements: number;
    functionBodiesNotUnderstood: number;
    defaultsNotFollowed: number;
    doBlocks: number;
  };
  /** DO blocks that hold statements the model reads (dynamic.ts), and the ones not followed. */
  dynamic: {
    blocks: number;
    resolved: number;
    /** Statements applied from DO blocks (each loop pass counts). */
    applied: number;
    unresolved: UnresolvedDynamic[];
  };
}

/** A DO block the reader could not follow in full, and what it may have changed. */
export interface UnresolvedDynamic extends Located {
  /** Why: loop_source, condition, name_unknown, parse or execute_unknown (the first part's). */
  reason: string;
  /** The statement kinds not applied (create policy, revoke, drop table, ...). */
  kinds: string[];
  /** The model's objects it names (`table:x`, `view:x`, `function:x`), as graph natural keys. */
  touches: string[];
}

/** What a reader is given: the tree's paths and a reader that returns undefined for a missing file. */
export interface MigrationInput {
  paths: readonly string[];
  read: (path: string) => Promise<string | undefined>;
}

export const TABLE_PRIVILEGES = [
  'select',
  'insert',
  'update',
  'delete',
  'truncate',
  'references',
  'trigger',
  'maintain',
] as const;

const STATEMENT_EVIDENCE_MAX = 300;

function evidenceOf(path: string, line: number, text: string): Evidence {
  return { path, line, statement: cutText(text, STATEMENT_EVIDENCE_MAX) };
}

/** Strips SQL line and nested block comments while keeping single-quoted string literals intact. */
function stripSqlCommentsKeepingStrings(raw: string): string {
  let out = '';
  let i = 0;
  const n = raw.length;
  while (i < n) {
    const c = raw[i] ?? '';
    const next = raw[i + 1] ?? '';
    if (c === '-' && next === '-') {
      const end = raw.indexOf('\n', i);
      i = end < 0 ? n : end;
      out += ' ';
      continue;
    }
    if (c === '/' && next === '*') {
      let depth = 1;
      let k = i + 2;
      while (k < n && depth > 0) {
        if (raw[k] === '/' && raw[k + 1] === '*') {
          depth += 1;
          k += 2;
        } else if (raw[k] === '*' && raw[k + 1] === '/') {
          depth -= 1;
          k += 2;
        } else k += 1;
      }
      out += ' ';
      i = k;
      continue;
    }
    if (c === "'") {
      let k = i + 1;
      while (k < n) {
        if (raw[k] === "'") {
          if (raw[k + 1] === "'") {
            k += 2;
            continue;
          }
          break;
        }
        k += 1;
      }
      out += raw.slice(i, Math.min(k + 1, n));
      i = k + 1;
      continue;
    }
    out += c;
    i += 1;
  }
  return out;
}

/** Whether a view's raw CREATE/ALTER statement sets `security_invoker` to a truthy Postgres boolean. */
function hasTruthySecurityInvoker(raw: string): boolean {
  const cleaned = stripSqlCommentsKeepingStrings(raw);
  // Only inspect options before `AS SELECT` (or entire statement for ALTER VIEW ... SET (...)).
  const header = cleaned.split(/\bas\b/i)[0] ?? cleaned;
  return /\bsecurity_invoker\s*=\s*(?:'\s*(?:true|on|1)\s*'|true|on|1)(?![A-Za-z0-9_])/i.test(
    header
  );
}

const RE = {
  createTable: new RegExp(
    String.raw`^create\s+(?:(?:global|local)\s+)?(temp\s+|temporary\s+)?(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?(${QNAME})`,
    'i'
  ),
  createView: new RegExp(
    String.raw`^create\s+(?:or\s+replace\s+)?(?:(?:temp|temporary)\s+)?(?:recursive\s+)?(?:materialized\s+)?view\s+(?:if\s+not\s+exists\s+)?(${QNAME})(.*)$`,
    'i'
  ),
  dropTable: new RegExp(
    String.raw`^drop\s+table\s+(?:if\s+exists\s+)?(${QNAME}(?:\s*,\s*${QNAME})*)`,
    'i'
  ),
  dropView: new RegExp(
    String.raw`^drop\s+(?:materialized\s+)?view\s+(?:if\s+exists\s+)?(${QNAME}(?:\s*,\s*${QNAME})*)`,
    'i'
  ),
  alterTable: new RegExp(
    String.raw`^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(${QNAME})\s+(.*)$`,
    'i'
  ),
  alterView: new RegExp(
    String.raw`^alter\s+(?:materialized\s+)?view\s+(?:if\s+exists\s+)?(${QNAME})\s+(.*)$`,
    'i'
  ),
  createPolicy: new RegExp(
    String.raw`^create\s+policy\s+(${IDENT})\s+on\s+(?:table\s+)?(${QNAME})(.*)$`,
    'i'
  ),
  dropPolicy: new RegExp(
    String.raw`^drop\s+policy\s+(?:if\s+exists\s+)?(${IDENT})\s+on\s+(?:table\s+)?(${QNAME})`,
    'i'
  ),
  alterPolicy: new RegExp(
    String.raw`^alter\s+policy\s+(${IDENT})\s+on\s+(?:table\s+)?(${QNAME})\s+(.*)$`,
    'i'
  ),
  // The privileges end at the first `on`, the objects at the first `to` or `from` after it: when no
  // match follows from there, none follows from a later one.
  grant:
    /^grant\s+(.(?:(?!\son\s).)*)\s+on\s+(.(?:(?!\sto\s).)*)\s+to\s+(.+?)(?:\s+with\s+grant\s+option)?(?:\s+granted\s+by\s+\S+)?$/i,
  revoke:
    /^revoke\s+(?:grant\s+option\s+for\s+)?(.(?:(?!\son\s).)*)\s+on\s+(.(?:(?!\sfrom\s).)*)\s+from\s+(.+?)(?:\s+granted\s+by\s+\S+)?(?:\s+(?:cascade|restrict))?$/i,
  // Each list ends at the first words that can follow it, for the same reason.
  alterDefault:
    /^alter\s+default\s+privileges\s+(?:for\s+(?:role|user)\s+(.(?:(?!\s(?:in\s+schema|grant|revoke)\s).)*)\s+)?(?:in\s+schema\s+(.(?:(?!\s(?:grant|revoke)\s).)*)\s+)?(grant|revoke)\s+(?:grant\s+option\s+for\s+)?(.(?:(?!\son\s+(?:tables|functions|routines|sequences|types|schemas)\s+(?:to|from)\s).)*)\s+on\s+(tables|functions|routines|sequences|types|schemas)\s+(?:to|from)\s+(.+?)(?:\s+with\s+grant\s+option)?(?:\s+(?:cascade|restrict))?$/i,
  createFunction: new RegExp(
    String.raw`^create\s+(?:or\s+replace\s+)?(?:function|procedure)\s+(${QNAME})\s*\(`,
    'i'
  ),
  dropFunction: new RegExp(
    String.raw`^drop\s+(?:function|procedure)\s+(?:if\s+exists\s+)?(.*?)(?:\s+(?:cascade|restrict))?$`,
    'i'
  ),
  alterFunction: new RegExp(
    String.raw`^alter\s+(?:function|procedure)\s+(${QNAME})\s*(\([^)]*\))?\s*(.*)$`,
    'i'
  ),
  insertBuckets: /^insert\s+into\s+storage\s*\.\s*buckets\s*\(([^)]*)\)/i,
};

/** The argument list after a function name, from its `(` to the matching `)`, normalised. */
export function argumentsAt(text: string, open: number): string {
  let depth = 0;
  for (let k = open; k < text.length; k += 1) {
    if (text[k] === '(') depth += 1;
    else if (text[k] === ')') {
      depth -= 1;
      if (depth === 0)
        return text
          .slice(open + 1, k)
          .replace(/\s+/g, ' ')
          .trim()
          .toLowerCase();
    }
  }
  return text
    .slice(open + 1)
    .trim()
    .toLowerCase();
}

const TYPE_ALIASES: Readonly<Record<string, string>> = {
  int: 'integer',
  int4: 'integer',
  int2: 'smallint',
  int8: 'bigint',
  bool: 'boolean',
  varchar: 'character varying',
  char: 'character',
  float8: 'double precision',
  float4: 'real',
  decimal: 'numeric',
  timestamptz: 'timestamp with time zone',
  timetz: 'time with time zone',
};
/** Type names of more than one word: their first word is not an argument's name. */
const MULTI_WORD_TYPE = /^(?:double|character|timestamp|time|bit|interval|national)\b/;

/**
 * An argument list (as argumentsAt gives it) reduced to its types, the way Postgres tells overloads
 * apart: names, defaults and OUT arguments dropped, common aliases and `public.` resolved, and a
 * length or precision dropped. `p_id uuid, p_n int default 1` and `uuid, integer` are the same.
 */
export function argTypes(args: string): string {
  const types: string[] = [];
  for (const part of splitTopLevel(args)) {
    let text = part
      .replace(/\s+default\s+[\s\S]*$/i, '')
      .replace(/\s*=[\s\S]*$/, '')
      .trim()
      .toLowerCase();
    const mode = /^(in|out|inout|variadic)\s+/.exec(text);
    if (mode?.[1] === 'out') continue;
    if (mode !== null) text = text.slice(mode[0].length);
    const words = text.split(/\s+/);
    if (words.length >= 2 && !MULTI_WORD_TYPE.test(text)) text = words.slice(1).join(' ');
    text = text
      .replace(/\([^)]*\)/g, '')
      .replace(/^public\./, '')
      .replace(/\s+/g, ' ')
      .trim();
    const array = text.endsWith('[]') ? '[]' : '';
    const base = array === '' ? text : text.slice(0, -2).trim();
    const aliased = Object.hasOwn(TYPE_ALIASES, base) ? TYPE_ALIASES[base] : undefined;
    types.push(`${aliased ?? base}${array}`);
  }
  return types.join(', ');
}

/** The grantee roles of a GRANT or REVOKE, as resolved names. */
export function roleList(text: string): string[] {
  return splitTopLevel(text).map((role) => identifier(role.replace(/^group\s+/i, '')));
}

/** The privileges a GRANT or REVOKE names: `all` is every table privilege and execute. */
function privilegeList(text: string): Set<string> {
  const named = splitTopLevel(text).map(
    (part) => /^[a-z_]+/i.exec(part.trim())?.[0]?.toLowerCase() ?? ''
  );
  if (named.includes('all')) return new Set([...TABLE_PRIVILEGES, 'execute', 'usage']);
  return new Set(named.filter((name) => name !== ''));
}

/** The objects a GRANT or REVOKE names, as `table:schema.name` or `function:schema.name` keys. */
export function grantObjects(text: string): string[] {
  // `all <kind> in schema s`: tables and functions (routines, procedures) count, sequences and
  // anything else do not. (Avoid reading `all sequences` as a table name.)
  const all = /^all\s+(\w+)\s+in\s+schema\s+(.+)$/i.exec(text);
  if (all?.[1] !== undefined && all[2] !== undefined) {
    const named = all[1].toLowerCase();
    const kind =
      named === 'tables'
        ? 'all_tables'
        : ['functions', 'routines', 'procedures'].includes(named)
          ? 'all_functions'
          : undefined;
    if (kind === undefined) return [];
    return splitTopLevel(all[2]).map((schema) => `${kind}:${identifier(schema)}`);
  }
  const typed =
    /^(table|function|routine|procedure|sequence|schema|type|domain|database|language|foreign\s+\w+|large\s+object)\s+(.+)$/i.exec(
      text
    );
  const kind = typed?.[1]?.toLowerCase() ?? 'table';
  const names = typed?.[2] ?? text;
  if (kind !== 'table' && kind !== 'function' && kind !== 'routine' && kind !== 'procedure') {
    return [];
  }
  const prefix = kind === 'table' ? 'table' : 'function';
  return splitTopLevel(names).map((name) => {
    const bare = name.replace(/\(.*$/s, '');
    return `${prefix}:${qualifiedName(bare)}`;
  });
}

/** The column names of a CREATE TABLE statement's list, lower case; empty for `as select` and the like. */
function columnsOf(text: string, nameEnd: number): string[] {
  const open = text.indexOf('(', nameEnd);
  if (open < 0 || text.slice(nameEnd, open).trim() !== '') return [];
  const inner = argumentsAt(text, open);
  const columns: string[] = [];
  for (const part of splitTopLevel(inner)) {
    const first = new RegExp(`^${IDENT}`).exec(part.trim())?.[0];
    if (first === undefined) continue;
    const name = identifier(first);
    if (['constraint', 'primary', 'unique', 'foreign', 'check', 'exclude', 'like'].includes(name))
      continue;
    columns.push(name);
  }
  return columns;
}

/** The tables and views a query (blanked text) reads from, by FROM and JOIN, as qualified names. */
function relationsRead(text: string): string[] {
  const found = new Set<string>();
  for (const match of text.matchAll(
    new RegExp(String.raw`\b(?:from|join)\s+(?:only\s+)?(?:lateral\s+)?(${QNAME})`, 'gi')
  )) {
    if (match[1] !== undefined) found.add(qualifiedName(match[1]));
  }
  return [...found];
}

type DefaultMap = Map<string, Set<string>>;

/** The default privileges new objects get, as the migrations have left them so far. */
interface Defaults {
  publicTables: DefaultMap;
  publicFunctions: DefaultMap;
  globalTables: DefaultMap;
  globalFunctions: DefaultMap;
}

function initialDefaults(): Defaults {
  const supabaseRoles = ['anon', 'authenticated', 'service_role'];
  return {
    publicTables: new Map(supabaseRoles.map((role) => [role, new Set<string>(TABLE_PRIVILEGES)])),
    publicFunctions: new Map(supabaseRoles.map((role) => [role, new Set(['execute'])])),
    globalTables: new Map(),
    globalFunctions: new Map([['public', new Set(['execute'])]]),
  };
}

function defaultsFor(maps: DefaultMap[]): Map<string, Set<string>> {
  const merged = new Map<string, Set<string>>();
  for (const map of maps) {
    for (const [role, privileges] of map) {
      const held = merged.get(role) ?? new Set<string>();
      for (const privilege of privileges) held.add(privilege);
      if (held.size > 0) merged.set(role, held);
    }
  }
  return merged;
}

function addAccess(
  access: Map<string, Map<string, Access>>,
  object: string,
  role: string,
  privileges: Iterable<string>,
  inferred: boolean,
  evidence: Evidence
): void {
  const roles = access.get(object) ?? new Map<string, Access>();
  const held = roles.get(role);
  if (held === undefined) {
    roles.set(role, { privileges: new Set(privileges), inferred, evidence });
  } else {
    for (const privilege of privileges) held.privileges.add(privilege);
    // A GRANT makes the access explicit and is the evidence shown.
    if (!inferred && held.inferred) {
      held.inferred = false;
      held.evidence = evidence;
    }
  }
  access.set(object, roles);
}

function removeAccess(
  access: Map<string, Map<string, Access>>,
  object: string,
  role: string,
  privileges: ReadonlySet<string>
): void {
  const held = access.get(object)?.get(role);
  if (held === undefined) return;
  for (const privilege of privileges) held.privileges.delete(privilege);
  if (held.privileges.size === 0) access.get(object)?.delete(role);
}

/** The value of `col` in each VALUES tuple of an INSERT, raw (quotes kept). */
function insertedValues(raw: string, columns: string[]): Record<string, string>[] {
  const valuesAt = raw.search(/\bvalues\b/i);
  if (valuesAt < 0) return [];
  const rows: Record<string, string>[] = [];
  const text = raw.slice(valuesAt + 6);
  let depth = 0;
  let start = -1;
  for (let k = 0; k < text.length; k += 1) {
    const c = text[k];
    if (c === "'") {
      const close = text.indexOf("'", k + 1);
      k = close < 0 ? text.length : close;
      continue;
    }
    if (c === '(') {
      if (depth === 0) start = k + 1;
      depth += 1;
    } else if (c === ')') {
      depth -= 1;
      if (depth === 0 && start >= 0) {
        const parts = splitTopLevel(text.slice(start, k));
        rows.push(Object.fromEntries(columns.map((column, index) => [column, parts[index] ?? ''])));
      }
    } else if (depth === 0 && c === ';') break;
  }
  return rows;
}

const CALLER_CHECK = /\bauth\s*\.\s*(?:uid|jwt|role|email)\s*\(/i;
const ACCESS_HELPER =
  /(?:^|\.)_?(?:assert|is|has|can|require|check|ensure)_[a-z0-9_]*(?:admin|member|owner|role|access|permission|self|auth|service|staff|manager|editor)/;

/** Reads a function's body for what it writes, reads and calls (all inferred). */
function readBody(
  fn: FunctionState,
  model: MigrationModel,
  knownFunctions: ReadonlySet<string>
): void {
  if (fn.body === null) {
    fn.notUnderstood = !['c', 'internal'].includes(fn.language);
    return;
  }
  if (fn.language !== 'sql' && fn.language !== 'plpgsql') {
    fn.notUnderstood = true;
    return;
  }
  const blanked = blankLayout(fn.body);
  // Line offsets of the body, for evidence lines.
  const lineStarts = [0];
  for (let k = 0; k < blanked.length; k += 1)
    if (blanked.charCodeAt(k) === 10) lineStarts.push(k + 1);
  const at = (index: number): Evidence => {
    let low = 0;
    let high = lineStarts.length - 1;
    while (low < high) {
      const mid = (low + high + 1) >> 1;
      if ((lineStarts[mid] ?? 0) <= index) low = mid;
      else high = mid - 1;
    }
    const start = lineStarts[low] ?? 0;
    const end = blanked.indexOf('\n', start);
    const text = blanked
      .slice(start, end < 0 ? blanked.length : end)
      .replace(/\s+/g, ' ')
      .trim();
    return evidenceOf(fn.path, fn.bodyLine + low, text);
  };
  const known = (name: string): boolean => model.tables.has(name) || model.views.has(name);
  const seenWrites = new Set<string>();
  for (const match of blanked.matchAll(
    new RegExp(
      String.raw`\b(?:insert\s+into|update|delete\s+from|merge\s+into|truncate(?:\s+table)?)\s+(?:only\s+)?(${QNAME})`,
      'gi'
    )
  )) {
    const name = qualifiedName(match[1] ?? '');
    if (!known(name) || seenWrites.has(name)) continue;
    seenWrites.add(name);
    fn.writes.push({ name, at: at(match.index) });
  }
  const seenReads = new Set<string>();
  for (const match of blanked.matchAll(
    new RegExp(String.raw`\b(?:from|join)\s+(?:only\s+)?(?:lateral\s+)?(${QNAME})`, 'gi')
  )) {
    if (/\bdelete\s*$/i.test(blanked.slice(Math.max(0, match.index - 12), match.index))) continue;
    const name = qualifiedName(match[1] ?? '');
    if (!known(name) || seenReads.has(name)) continue;
    seenReads.add(name);
    fn.reads.push({ name, at: at(match.index) });
  }
  const seenCalls = new Set<string>();
  for (const match of blanked.matchAll(new RegExp(String.raw`(${QNAME})\s*\(`, 'g'))) {
    const name = qualifiedName(match[1] ?? '');
    if (name === fn.name || !knownFunctions.has(name) || seenCalls.has(name)) continue;
    seenCalls.add(name);
    fn.calls.push({ name, at: at(match.index) });
  }
  fn.notUnderstood = fn.language === 'plpgsql' && /\bexecute\b/i.test(blanked);
  fn.callerCheck =
    CALLER_CHECK.test(blanked) ||
    fn.body.includes('request.jwt') ||
    fn.calls.some((call) => ACCESS_HELPER.test(call.name));
}

/** What the narrowing rule reads of a policy: the model's PolicyState, or a live catalog row. */
export interface PolicyShape {
  name: string;
  permissive: boolean;
  roles: readonly string[];
  command: PolicyCommand;
  usingTrue: boolean;
  checkTrue: boolean;
}

export type RowCommand = Exclude<PolicyCommand, 'all'>;

/**
 * The restrictive policy that narrows `role`'s `command` on a table, given the table's policies, or
 * undefined. Postgres lets a row through row-level security only when one permissive policy and
 * every restrictive policy for the role and command allow it, so a restrictive policy whose
 * expression is not literally true narrows whatever the permissive ones open. A restrictive policy
 * for another role (PUBLIC counts for every role) or another command does not, nor one that is
 * always true: for an insert its WITH CHECK is read, for the other commands its USING.
 */
export function narrowingPolicy<P extends PolicyShape>(
  policies: Iterable<P>,
  role: string,
  command: RowCommand
): P | undefined {
  for (const policy of policies) {
    if (policy.permissive) continue;
    if (!policy.roles.includes(role) && !policy.roles.includes('public')) continue;
    if (policy.command !== 'all' && policy.command !== command) continue;
    const alwaysTrue = command === 'insert' ? policy.checkTrue : policy.usingTrue;
    if (!alwaysTrue) return policy;
  }
  return undefined;
}

/**
 * The restrictive policy that narrows every command of `commands` for `role`, or undefined when one
 * of them is left open (a permissive `all` opens insert, update and delete for a write).
 */
export function narrowingFor<P extends PolicyShape>(
  policies: readonly P[],
  role: string,
  commands: readonly RowCommand[]
): P | undefined {
  let first: P | undefined;
  for (const command of commands) {
    const narrowing = narrowingPolicy(policies, role, command);
    if (narrowing === undefined) return undefined;
    first ??= narrowing;
  }
  return first;
}

/** The row commands a policy's command covers. */
export function rowCommands(command: PolicyCommand, write: boolean): RowCommand[] {
  if (command !== 'all') return [command];
  return write ? ['insert', 'update', 'delete'] : ['select'];
}

const POLICY_COMMANDS: readonly PolicyCommand[] = ['all', 'select', 'insert', 'update', 'delete'];

function policyCommand(text: string | undefined): PolicyCommand {
  const lower = text?.toLowerCase();
  return POLICY_COMMANDS.find((command) => command === lower) ?? 'all';
}

function relationNames(text: string): string[] {
  return splitTopLevel(text).map((name) => qualifiedName(name));
}

/** Reads one Supabase project's migrations, in file-name order, into its final state. */
export async function readMigrations(root: string, input: MigrationInput): Promise<MigrationModel> {
  const files = input.paths
    .filter((file) => file.startsWith(`${root}/migrations/`) && file.endsWith('.sql'))
    .filter((file) => !file.slice(root.length + '/migrations/'.length).includes('/'))
    .sort();
  const model: MigrationModel = {
    root,
    files,
    unreadFiles: [],
    tables: new Map(),
    views: new Map(),
    policies: new Map(),
    tableGrants: new Map(),
    functionGrants: new Map(),
    functions: new Map(),
    tableAccess: new Map(),
    functionAccess: new Map(),
    buckets: new Map(),
    counts: { statements: 0, functionBodiesNotUnderstood: 0, defaultsNotFollowed: 0, doBlocks: 0 },
    dynamic: { blocks: 0, resolved: 0, applied: 0, unresolved: [] },
  };
  const { tables, views, policies, tableGrants, functionGrants, functions } = model;
  const defaults = initialDefaults();
  // The tables and functions a GRANT or REVOKE names, with `all ... in schema` read as the ones
  // the migrations have created in that schema so far (the checks' reading: tables only).
  const grantTargets = (text: string): { kind: 'table' | 'function'; name: string }[] =>
    grantObjects(text).flatMap((object) => {
      const [kind = '', name = ''] = object.split(/:(.*)/s);
      if (kind === 'table' || kind === 'function') return [{ kind, name }];
      const schema = `${name}.`;
      if (kind === 'all_tables') {
        return [...tables.keys()]
          .filter((table) => table.startsWith(schema))
          .map((table) => ({ kind: 'table' as const, name: table }));
      }
      const names = new Set(
        [...functions.values()].map((fn) => fn.name).filter((fn) => fn.startsWith(schema))
      );
      return [...names].map((fn) => ({ kind: 'function' as const, name: fn }));
    });
  // The same, for privileges: `all tables` covers views too, as in Postgres.
  const accessTargets = (text: string): { kind: 'table' | 'function'; name: string }[] =>
    grantObjects(text).flatMap((object) => {
      const [kind = '', name = ''] = object.split(/:(.*)/s);
      if (kind === 'table' || kind === 'function') return [{ kind, name }];
      const schema = `${name}.`;
      if (kind === 'all_tables') {
        return [...tables.keys(), ...views.keys()]
          .filter((table) => table.startsWith(schema))
          .map((table) => ({ kind: 'table' as const, name: table }));
      }
      const names = new Set(
        [...functions.values()].map((fn) => fn.name).filter((fn) => fn.startsWith(schema))
      );
      return [...names].map((fn) => ({ kind: 'function' as const, name: fn }));
    });
  const applyDefaults = (kind: 'table' | 'function', name: string, evidence: Evidence): void => {
    const schema = name.split('.')[0] ?? 'public';
    const merged =
      kind === 'table'
        ? defaultsFor(
            schema === 'public'
              ? [defaults.globalTables, defaults.publicTables]
              : [defaults.globalTables]
          )
        : defaultsFor(
            schema === 'public'
              ? [defaults.globalFunctions, defaults.publicFunctions]
              : [defaults.globalFunctions]
          );
    const access = kind === 'table' ? model.tableAccess : model.functionAccess;
    for (const [role, privileges] of merged)
      addAccess(access, name, role, privileges, true, evidence);
  };

  // The model as a catalog query sees it at this point of the migrations (dynamic.ts).
  const catalog: CatalogView = {
    tables: () => tables.keys(),
    views: () => views.keys(),
    functions: () => [...functions.values()].map((fn) => fn.name),
    policies: () => [...policies.values()].map((p) => ({ table: p.table, name: p.name })),
  };
  // One statement, written in a migration or run by a DO block, applied to the model in order.
  const applyStatement = (statement: Statement, file: string): void => {
    {
      const at = { path: file, line: statement.line };
      const sql = statement.text;
      const evidence = evidenceOf(file, statement.line, sql);
      let match: RegExpExecArray | null;
      if (/^do\b/i.test(sql)) {
        model.counts.doBlocks += 1;
        // What the block runs, written out or built with EXECUTE, applied in order (dynamic.ts).
        const result = runDoBlock(statement.raw, statement.rawLine, catalog, (built, line) => {
          for (const resolved of splitStatements(built))
            applyStatement({ ...resolved, line, rawLine: line }, file);
        });
        if (result.relevant === 0 && result.unresolved.length === 0) return;
        model.dynamic.blocks += 1;
        model.dynamic.applied += result.applied;
        if (result.unresolved.length === 0) {
          model.dynamic.resolved += 1;
          return;
        }
        const natural = (name: string): string | undefined =>
          tables.has(name)
            ? `table:${name}`
            : views.has(name)
              ? `view:${name}`
              : [...functions.values()].some((fn) => fn.name === name)
                ? `function:${name}`
                : undefined;
        const touches = new Set<string>();
        for (const name of [
          ...literalNames(statement.raw),
          ...result.unresolved.flatMap((part) => part.names),
        ]) {
          const found = natural(name);
          if (found !== undefined) touches.add(found);
        }
        model.dynamic.unresolved.push({
          path: file,
          line: statement.line,
          reason: result.unresolved[0]?.reason ?? 'parse',
          kinds: [...new Set(result.unresolved.flatMap((part) => part.kinds))],
          touches: [...touches].sort(),
        });
        // A block not followed that enables row-level security, such as a DO loop over a
        // list of its document tables: every table it names in a string literal counts as
        // enabled. A heuristic kept from before the blocks were run.
        if (/enable\s+row\s+level\s+security/i.test(statement.raw)) {
          for (const literal of statement.raw.matchAll(/'([A-Za-z_][A-Za-z0-9_.]*)'/g)) {
            const state = tables.get(qualifiedName(literal[1] ?? ''));
            if (state !== undefined) state.rls = true;
          }
        }
        return;
      }
      if ((match = RE.createTable.exec(sql)) !== null) {
        if (match[1] !== undefined || match[2] === undefined) return;
        const name = qualifiedName(match[2]);
        tables.set(name, {
          ...at,
          rls: false,
          columns: columnsOf(sql, match[0].length),
          evidence,
        });
        model.tableAccess.delete(name);
        applyDefaults('table', name, evidence);
      } else if ((match = RE.createView.exec(sql)) !== null) {
        const name = qualifiedName(match[1] ?? '');
        const rest = match[2] ?? '';
        const existed = views.has(name);
        views.set(name, {
          ...at,
          securityInvoker: hasTruthySecurityInvoker(statement.raw),
          reads: relationsRead(rest),
          evidence,
        });
        if (!existed) applyDefaults('table', name, evidence);
      } else if ((match = RE.alterView.exec(sql)) !== null) {
        const name = qualifiedName(match[1] ?? '');
        const rest = match[2] ?? '';
        const view = views.get(name);
        if (view !== undefined) {
          if (/\breset\s*\([^)]*\bsecurity_invoker\b/i.test(rest)) {
            view.securityInvoker = false;
          } else if (/\bset\s*\([^)]*\bsecurity_invoker\b/i.test(rest)) {
            view.securityInvoker = hasTruthySecurityInvoker(statement.raw);
          }
        }
      } else if ((match = RE.dropTable.exec(sql)) !== null) {
        const cascade = /\bcascade\s*$/i.test(sql);
        for (const name of splitTopLevel(match[1] ?? '')) {
          const table = qualifiedName(name);
          tables.delete(table);
          for (const [key, policy] of policies) if (policy.table === table) policies.delete(key);
          tableGrants.delete(table);
          model.tableAccess.delete(table);
          if (cascade) dropDependentViews(table);
        }
      } else if ((match = RE.dropView.exec(sql)) !== null) {
        const cascade = /\bcascade\s*$/i.test(sql);
        for (const view of relationNames(match[1] ?? '')) {
          views.delete(view);
          model.tableAccess.delete(view);
          if (cascade) dropDependentViews(view);
        }
      } else if ((match = RE.alterTable.exec(sql)) !== null) {
        const table = qualifiedName(match[1] ?? '');
        const rest = match[2] ?? '';
        const rename = new RegExp(String.raw`^rename\s+to\s+(${IDENT})$`, 'i').exec(rest);
        if (rename?.[1] !== undefined) {
          const renamed = `${table.split('.')[0] ?? 'public'}.${identifier(rename[1])}`;
          const state = tables.get(table);
          if (state !== undefined) {
            tables.delete(table);
            tables.set(renamed, state);
          }
          for (const [key, policy] of [...policies]) {
            if (policy.table !== table) continue;
            policies.delete(key);
            policy.table = renamed;
            policies.set(`${renamed}#${policy.name}`, policy);
          }
          const grant = tableGrants.get(table);
          if (grant !== undefined) {
            tableGrants.delete(table);
            tableGrants.set(renamed, grant);
          }
          const access = model.tableAccess.get(table);
          if (access !== undefined) {
            model.tableAccess.delete(table);
            model.tableAccess.set(renamed, access);
          }
          return;
        }
        const toggles = [...rest.matchAll(/\b(enable|disable)\s+row\s+level\s+security\b/gi)];
        const last = toggles.at(-1)?.[1];
        const state = tables.get(table);
        if (last !== undefined && state !== undefined) state.rls = last.toLowerCase() === 'enable';
        if (state !== undefined) {
          for (const added of rest.matchAll(
            new RegExp(String.raw`\badd\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?(${IDENT})`, 'gi')
          )) {
            const column = identifier(added[1] ?? '');
            if (!['constraint', 'primary', 'unique', 'foreign', 'check'].includes(column)) {
              if (!state.columns.includes(column)) state.columns.push(column);
            }
          }
        }
      } else if ((match = RE.createPolicy.exec(sql)) !== null) {
        const table = qualifiedName(match[2] ?? '');
        const name = identifier(match[1] ?? '');
        const rest = match[3] ?? '';
        const to = /\bto\s+(.+?)(?=\s+using\b|\s+with\s+check\b|$)/i.exec(rest);
        const command = /\bfor\s+(all|select|insert|update|delete)\b/i.exec(rest)?.[1];
        policies.set(`${table}#${name}`, {
          ...at,
          table,
          name,
          permissive: !/\bas\s+restrictive\b/i.test(rest),
          roles: to?.[1] === undefined ? ['public'] : roleList(to[1]),
          usingTrue: /\busing\s*\(+\s*true\s*\)+/i.test(rest),
          checkTrue: /\bwith\s+check\s*\(+\s*true\s*\)+/i.test(rest),
          command: policyCommand(command),
          evidence,
        });
      } else if ((match = RE.dropPolicy.exec(sql)) !== null) {
        policies.delete(`${qualifiedName(match[2] ?? '')}#${identifier(match[1] ?? '')}`);
      } else if ((match = RE.alterPolicy.exec(sql)) !== null) {
        const key = `${qualifiedName(match[2] ?? '')}#${identifier(match[1] ?? '')}`;
        const policy = policies.get(key);
        const rest = match[3] ?? '';
        if (policy === undefined) return;
        const rename = new RegExp(String.raw`^rename\s+to\s+(${IDENT})$`, 'i').exec(rest);
        if (rename?.[1] !== undefined) {
          policies.delete(key);
          policy.name = identifier(rename[1]);
          policies.set(`${policy.table}#${policy.name}`, policy);
          return;
        }
        const to = /\bto\s+(.+?)(?=\s+using\b|\s+with\s+check\b|$)/i.exec(rest);
        if (to?.[1] !== undefined) policy.roles = roleList(to[1]);
        if (/\busing\b/i.test(rest)) policy.usingTrue = /\busing\s*\(+\s*true\s*\)+/i.test(rest);
        if (/\bwith\s+check\b/i.test(rest))
          policy.checkTrue = /\bwith\s+check\s*\(+\s*true\s*\)+/i.test(rest);
        policy.evidence = evidence;
      } else if ((match = RE.grant.exec(sql)) !== null) {
        const roles = roleList(match[3] ?? '');
        for (const target of grantTargets(match[2] ?? '')) {
          const map = target.kind === 'table' ? tableGrants : functionGrants;
          const grant = map.get(target.name) ?? { ...at, roles: new Set<string>() };
          for (const role of roles) grant.roles.add(role);
          map.set(target.name, grant);
        }
        const privileges = privilegeList(match[1] ?? '');
        for (const target of accessTargets(match[2] ?? '')) {
          const access = target.kind === 'table' ? model.tableAccess : model.functionAccess;
          for (const role of roles)
            addAccess(access, target.name, role, privileges, false, evidence);
        }
      } else if ((match = RE.revoke.exec(sql)) !== null) {
        const roles = roleList(match[3] ?? '');
        for (const target of grantTargets(match[2] ?? '')) {
          const grant = (target.kind === 'table' ? tableGrants : functionGrants).get(target.name);
          if (grant === undefined) continue;
          for (const role of roles) grant.roles.delete(role);
        }
        const privileges = privilegeList(match[1] ?? '');
        for (const target of accessTargets(match[2] ?? '')) {
          const access = target.kind === 'table' ? model.tableAccess : model.functionAccess;
          for (const role of roles) removeAccess(access, target.name, role, privileges);
        }
      } else if ((match = RE.alterDefault.exec(sql)) !== null) {
        const forRoles = match[1] === undefined ? [] : roleList(match[1]);
        if (forRoles.some((role) => role !== 'postgres')) {
          model.counts.defaultsNotFollowed += 1;
          return;
        }
        const schemas =
          match[2] === undefined ? undefined : splitTopLevel(match[2]).map(identifier);
        const objects = (match[5] ?? '').toLowerCase();
        if (objects !== 'tables' && objects !== 'functions' && objects !== 'routines') return;
        const tablesKind = objects === 'tables';
        const maps: DefaultMap[] =
          schemas === undefined
            ? [tablesKind ? defaults.globalTables : defaults.globalFunctions]
            : schemas.includes('public')
              ? [tablesKind ? defaults.publicTables : defaults.publicFunctions]
              : [];
        const privileges = privilegeList(match[4] ?? '');
        for (const map of maps) {
          for (const role of roleList(match[6] ?? '')) {
            const held = map.get(role) ?? new Set<string>();
            for (const privilege of privileges) {
              if (match[3]?.toLowerCase() === 'grant') held.add(privilege);
              else held.delete(privilege);
            }
            if (held.size === 0) map.delete(role);
            else map.set(role, held);
          }
        }
      } else if ((match = RE.createFunction.exec(sql)) !== null) {
        const name = qualifiedName(match[1] ?? '');
        const args = argumentsAt(sql, match[0].length - 1);
        // Keyed by argument types, as Postgres tells overloads apart (names and defaults are not).
        const key = `${name}(${argTypes(args)})`;
        const existed = functions.has(key);
        const blankedRaw = blankLayout(statement.raw);
        const bodyOpen = /\bas\s+(\$[A-Za-z_0-9]*\$)/i.exec(blankedRaw);
        let body: string | null = null;
        let bodyLine = statement.line;
        if (bodyOpen?.[1] !== undefined) {
          const start = bodyOpen.index + bodyOpen[0].length;
          const close = blankedRaw.indexOf(bodyOpen[1], start);
          body = statement.raw.slice(start, close < 0 ? statement.raw.length : close);
          let newlines = 0;
          for (let k = 0; k < start; k += 1) if (statement.raw.charCodeAt(k) === 10) newlines += 1;
          bodyLine = statement.rawLine + newlines;
        }
        functions.set(key, {
          ...at,
          name,
          args,
          definer: /\bsecurity\s+definer\b/i.test(sql),
          pinned: /\bset\s+search_path\b/i.test(sql),
          language: (/\blanguage\s+([a-z0-9_]+)/i.exec(sql)?.[1] ?? 'sql').toLowerCase(),
          returns: (/\breturns\s+(?:setof\s+)?([a-z_]+)/i.exec(sql)?.[1] ?? '').toLowerCase(),
          evidence,
          body,
          bodyLine,
          writes: [],
          reads: [],
          calls: [],
          notUnderstood: false,
          callerCheck: false,
        });
        if (!existed) applyDefaults('function', name, evidence);
      } else if ((match = RE.dropFunction.exec(sql)) !== null) {
        for (const item of splitTopLevel(match[1] ?? '')) {
          const open = item.indexOf('(');
          const name = qualifiedName(open < 0 ? item : item.slice(0, open));
          const args = open < 0 ? undefined : argTypes(argumentsAt(item, open));
          for (const [key, fn] of functions) {
            if (fn.name === name && (args === undefined || argTypes(fn.args) === args))
              functions.delete(key);
          }
          if (![...functions.values()].some((fn) => fn.name === name)) {
            functionGrants.delete(name);
            model.functionAccess.delete(name);
          }
        }
      } else if ((match = RE.alterFunction.exec(sql)) !== null) {
        const name = qualifiedName(match[1] ?? '');
        const args = match[2] === undefined ? undefined : argTypes(argumentsAt(match[2], 0));
        const rest = match[3] ?? '';
        const rename = new RegExp(String.raw`^rename\s+to\s+(${IDENT})$`, 'i').exec(rest);
        if (rename?.[1] !== undefined) {
          const renamed = `${name.split('.')[0] ?? 'public'}.${identifier(rename[1])}`;
          for (const [key, fn] of [...functions]) {
            if (fn.name !== name || (args !== undefined && argTypes(fn.args) !== args)) continue;
            functions.delete(key);
            fn.name = renamed;
            functions.set(`${renamed}(${argTypes(fn.args)})`, fn);
          }
          // Access is kept per name: the new name takes the old one's, which stays only while an
          // overload keeps the old name.
          const remains = [...functions.values()].some((fn) => fn.name === name);
          const access = model.functionAccess.get(name);
          if (access !== undefined) {
            model.functionAccess.set(renamed, new Map(access));
            if (!remains) model.functionAccess.delete(name);
          }
          const grant = functionGrants.get(name);
          if (grant !== undefined) {
            functionGrants.set(renamed, { ...grant, roles: new Set(grant.roles) });
            if (!remains) functionGrants.delete(name);
          }
          return;
        }
        for (const fn of functions.values()) {
          if (fn.name !== name || (args !== undefined && argTypes(fn.args) !== args)) continue;
          if (/\bset\s+search_path\b/i.test(rest)) fn.pinned = true;
          if (/\breset\s+(search_path|all)\b/i.test(rest)) fn.pinned = false;
          if (/\bsecurity\s+invoker\b/i.test(rest)) fn.definer = false;
          if (/\bsecurity\s+definer\b/i.test(rest)) fn.definer = true;
        }
      } else if ((match = RE.insertBuckets.exec(sql)) !== null) {
        const columns = splitTopLevel(match[1] ?? '').map(identifier);
        for (const row of insertedValues(statement.raw, columns)) {
          const id = (row.id ?? row.name ?? '').replace(/^'|'$/g, '');
          if (id === '') continue;
          model.buckets.set(id, {
            ...at,
            id,
            public: /^true$/i.test((row.public ?? '').trim()),
            evidence,
          });
        }
      }
    }
  };
  // A view dropped with CASCADE, or whose table was, takes the views that read it along.
  const dropDependentViews = (name: string): void => {
    for (const [view, state] of views) {
      if (!state.reads.includes(name)) continue;
      views.delete(view);
      model.tableAccess.delete(view);
      dropDependentViews(view);
    }
  };

  for (const file of files) {
    const text = await input.read(file);
    if (text === undefined) {
      model.unreadFiles.push(file);
      continue;
    }
    for (const statement of splitStatements(text)) {
      model.counts.statements += 1;
      applyStatement(statement, file);
    }
  }
  const knownFunctions = new Set([...functions.values()].map((fn) => fn.name));
  for (const fn of functions.values()) {
    readBody(fn, model, knownFunctions);
    if (fn.notUnderstood) model.counts.functionBodiesNotUnderstood += 1;
  }
  return model;
}

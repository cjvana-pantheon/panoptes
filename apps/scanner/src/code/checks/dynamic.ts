// Follows the DO blocks of a migration far enough to apply what they do to the model: the
// statements they run, written out or built with EXECUTE, for the kinds the model reads (policies,
// row-level security, grants, drops). It is a small interpreter of common PL/pgSQL migration loops,
// not a general one:
// - loops over a literal list (`FOREACH v IN ARRAY ARRAY['a', 'b']`, or an array variable declared
//   with one), over `SELECT * FROM (VALUES (...), ...) AS m (cols)`, over `unnest(ARRAY[...])`, and
//   over a catalog query (pg_tables, information_schema.tables, pg_class, pg_views, pg_proc,
//   pg_policies) whose WHERE compares the schema and name with =, <>, LIKE, IN or = ANY, answered
//   from the model as it stands at that migration;
// - `EXECUTE format('...', args)` with %I, %L and %s, and `EXECUTE '<literal>'`; an argument that
//   is an expression built at run time stands in as an expression that is not literally true;
// - IF and CONTINUE on conditions the model answers: `to_regclass(...) IS [NOT] NULL`, `[NOT]
//   EXISTS` over the same catalog queries, comparisons of loop fields with literals, and a boolean
//   set from `SELECT EXISTS (...) INTO`.
// A statement of a kind the model reads that sits under a condition it cannot answer, in a loop
// over a source it cannot list, or whose name is not known is not applied: it is returned as
// unresolved, with the kinds it would have run. Applying it anyway could hide a real exposure (a
// restrictive policy or a drop that may never have happened).

import { blankLayout, splitStatements } from './sql.js';

/** The objects a catalog query can list, as the model has them at this point of the migrations. */
export interface CatalogView {
  tables: () => Iterable<string>;
  views: () => Iterable<string>;
  functions: () => Iterable<string>;
  policies: () => Iterable<{ table: string; name: string }>;
}

export interface UnresolvedPart {
  line: number;
  /** loop_source (a loop over a source not listed), condition, name_unknown, parse, execute_unknown. */
  reason: string;
  kinds: string[];
  /** The objects (schema-qualified) the statements not followed name, as far as they are known. */
  names: string[];
}

export interface DoBlockResult {
  /** Statements of a kind the model reads that the block holds (static, or each EXECUTE site). */
  relevant: number;
  /** Statements applied to the model (each loop pass counts). */
  applied: number;
  unresolved: UnresolvedPart[];
}

/** Statements the model reads, whether written out or run by EXECUTE. */
const RELEVANT =
  /^(?:create\s+policy|drop\s+policy|alter\s+policy|grant\s|revoke\s|drop\s+table|drop\s+(?:materialized\s+)?view|drop\s+(?:function|procedure)|alter\s+(?:function|procedure)|create\s+(?:or\s+replace\s+)?(?:function|procedure|view|table)|alter\s+table\s[^;]*\b(?:row\s+level\s+security|rename)\b)/i;

/** The statement kind a relevant statement or template starts with, for the unresolved record. */
function kindOf(text: string): string {
  const match =
    /^(create\s+policy|drop\s+policy|alter\s+policy|grant|revoke|drop\s+table|drop\s+(?:materialized\s+)?view|drop\s+function|drop\s+procedure|alter\s+function|alter\s+procedure|create\s+(?:or\s+replace\s+)?\w+|alter\s+table)/i.exec(
      text.trim()
    );
  return (match?.[1] ?? 'statement').toLowerCase().replace(/\s+/g, ' ');
}

/** A placeholder for an expression built at run time: never literally true. */
export const RUN_TIME_EXPRESSION = 'run_time_expression';
const UNKNOWN_NAME = 'panoptes_unresolved_name';

type Value =
  | { kind: 'text'; text: string }
  | { kind: 'record'; scalar: string; fields: Record<string, string> }
  | { kind: 'array'; items: string[] }
  | { kind: 'bool'; value: boolean }
  | { kind: 'expr' };

type Tri = boolean | undefined;

// ---------------------------------------------------------------------------------------------
// Text helpers.

/** Splits at top-level commas, outside strings, dollar quotes, parentheses and brackets. */
export function splitArgs(text: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let current = '';
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i] ?? '';
    if (c === "'") {
      let k = i + 1;
      while (k < text.length) {
        if (text[k] === "'" && text[k + 1] === "'") k += 2;
        else if (text[k] === "'") break;
        else k += 1;
      }
      current += text.slice(i, k + 1);
      i = k;
      continue;
    }
    if (c === '$') {
      const tag = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(text.slice(i, i + 66));
      if (tag !== null) {
        const close = text.indexOf(tag[0], i + tag[0].length);
        const stop = close < 0 ? text.length : close + tag[0].length;
        current += text.slice(i, stop);
        i = stop - 1;
        continue;
      }
    }
    if (c === '(' || c === '[') depth += 1;
    if (c === ')' || c === ']') depth = Math.max(0, depth - 1);
    if (c === ',' && depth === 0) {
      parts.push(current.trim());
      current = '';
    } else current += c;
  }
  if (current.trim() !== '') parts.push(current.trim());
  return parts;
}

/** The index of the parenthesis that closes the one at `open` in `blanked` text, or -1. */
function closingParen(blanked: string, open: number): number {
  let depth = 0;
  for (let k = open; k < blanked.length; k += 1) {
    if (blanked[k] === '(') depth += 1;
    else if (blanked[k] === ')') {
      depth -= 1;
      if (depth === 0) return k;
    }
  }
  return -1;
}

/** A string literal's value ('a''b', E'a\'b'), or undefined when `text` is not one literal. */
function stringLiteral(text: string): string | undefined {
  const trimmed = text.trim();
  const dollar = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(trimmed);
  if (dollar !== null) {
    const tag = dollar[0];
    if (trimmed.length < tag.length * 2 || !trimmed.endsWith(tag)) return undefined;
    const inner = trimmed.slice(tag.length, -tag.length);
    return inner.includes(tag) ? undefined : inner;
  }
  const escaped = /^[eE]'/.test(trimmed);
  const body = escaped ? trimmed.slice(1) : trimmed;
  if (!body.startsWith("'") || !body.endsWith("'") || body.length < 2) return undefined;
  const inner = body.slice(1, -1);
  // One literal only: every inner quote doubled.
  if (/'(?!')/.test(inner.replace(/''/g, ''))) return undefined;
  const value = inner.replace(/''/g, "'");
  return escaped ? value.replace(/\\(.)/g, '$1') : value;
}

function quoteIdent(name: string): string {
  return /^[a-z_][a-z0-9_$]*$/.test(name) ? name : `"${name.replaceAll('"', '""')}"`;
}

function quoteLiteral(text: string): string {
  return `'${text.replaceAll("'", "''")}'`;
}

const MAX_STEPS = 50_000;
const MAX_RECURSION_DEPTH = 32;
const MAX_STRING_LENGTH = 64 * 1024;
const MAX_LIKE_PATTERN_LENGTH = 4_096;

class BudgetExceeded extends Error {
  readonly kind: string;

  constructor(kind: string) {
    super(`DO block ${kind}`);
    this.name = 'BudgetExceeded';
    this.kind = kind;
  }
}

/**
 * Linear/polynomial-bounded SQL LIKE matcher (no backtracking RegExp).
 * Supports `%` (any sequence of chars including newlines), `_` (any single char),
 * and `\` escaping the next character.
 */
function matchLike(rawValue: string, rawPattern: string, insensitive: boolean): boolean {
  if (rawPattern.length > MAX_LIKE_PATTERN_LENGTH || rawValue.length > MAX_STRING_LENGTH) {
    throw new BudgetExceeded('string_limit');
  }
  const value = insensitive ? rawValue.toLowerCase() : rawValue;
  const pattern = insensitive ? rawPattern.toLowerCase() : rawPattern;
  type Token = { kind: 'any' } | { kind: 'one' } | { kind: 'char'; ch: string };
  const tokens: Token[] = [];
  for (let i = 0; i < pattern.length; i += 1) {
    const c = pattern[i] ?? '';
    if (c === '\\') {
      const next = pattern[i + 1];
      if (next !== undefined) {
        tokens.push({ kind: 'char', ch: next });
        i += 1;
      } else {
        tokens.push({ kind: 'char', ch: '\\' });
      }
    } else if (c === '%') {
      if (tokens.at(-1)?.kind !== 'any') tokens.push({ kind: 'any' });
    } else if (c === '_') {
      tokens.push({ kind: 'one' });
    } else {
      tokens.push({ kind: 'char', ch: c });
    }
  }
  let s = 0;
  let p = 0;
  let starIdx = -1;
  let matchIdx = 0;
  while (s < value.length) {
    const tok = tokens[p];
    if (tok !== undefined && tok.kind === 'any') {
      starIdx = p;
      matchIdx = s;
      p += 1;
    } else if (tok !== undefined && (tok.kind === 'one' || tok.ch === value[s])) {
      s += 1;
      p += 1;
    } else if (starIdx >= 0) {
      p = starIdx + 1;
      matchIdx += 1;
      s = matchIdx;
    } else {
      return false;
    }
  }
  while (p < tokens.length && tokens[p]?.kind === 'any') p += 1;
  return p === tokens.length;
}

/** Splits `text` at a top-level keyword (and, or) outside parentheses and strings. */
function splitAtKeyword(text: string, keyword: 'and' | 'or'): string[] {
  const blanked = blankLayout(text);
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  const re = new RegExp(`^\\s${keyword}\\s`, 'i');
  for (let i = 0; i < blanked.length; i += 1) {
    const c = blanked[i];
    if (c === '(') depth += 1;
    else if (c === ')') depth -= 1;
    else if (depth === 0 && re.test(blanked.slice(i, i + keyword.length + 2))) {
      // `between a and b` is not a boolean and.
      if (keyword === 'and' && /\bbetween\s+\S+\s*$/i.test(blanked.slice(start, i))) continue;
      parts.push(text.slice(start, i));
      start = i + keyword.length + 1;
    }
  }
  parts.push(text.slice(start));
  return parts.map((part) => part.trim()).filter((part) => part !== '');
}

/** `(x)` with the outer parentheses removed when they wrap the whole text. */
function unwrap(text: string): string {
  let current = text.trim();
  while (current.startsWith('(')) {
    const close = closingParen(blankLayout(current), 0);
    if (close !== current.length - 1) break;
    current = current.slice(1, -1).trim();
  }
  return current;
}

// ---------------------------------------------------------------------------------------------
// Catalog queries.

interface Candidate {
  schema: string;
  name: string;
  /** r (table), v (view), f (function) or a policy. */
  kind: 'r' | 'v' | 'f' | 'policy';
  policy?: string;
}

/** The value of a catalog column for a candidate, or undefined when the column is not known. */
function columnValue(column: string, candidate: Candidate): string | undefined {
  const bare = column.toLowerCase().replace(/^[a-z_][a-z0-9_]*\./, '');
  if (/^[a-z_][a-z0-9_]*\.oid::(?:regclass|regprocedure|regproc)$/.test(column.toLowerCase()))
    return `${candidate.schema}.${candidate.name}`;
  switch (bare) {
    case 'schemaname':
    case 'table_schema':
    case 'nspname':
      return candidate.schema;
    case 'tablename':
    case 'table_name':
    case 'relname':
    case 'proname':
    case 'viewname':
      return candidate.name;
    case 'policyname':
    case 'polname':
      return candidate.policy;
    case 'relkind':
      return candidate.kind === 'r' ? 'r' : candidate.kind === 'v' ? 'v' : undefined;
    case 'table_type':
      return candidate.kind === 'r' ? 'BASE TABLE' : candidate.kind === 'v' ? 'VIEW' : undefined;
    case 'prokind':
      return candidate.kind === 'f' ? 'f' : undefined;
    default:
      return undefined;
  }
}

interface QueryContext {
  catalog: CatalogView;
  env: Map<string, Value>;
}

/** A value an expression on the right of a comparison names: a literal or a variable. */
function scalarOf(text: string, env: Map<string, Value>): string | undefined {
  const literal = stringLiteral(text);
  if (literal !== undefined) return literal;
  const ref = /^([a-z_][a-z0-9_]*)(?:\.([a-z_][a-z0-9_]*))?$/i.exec(text.trim());
  if (ref?.[1] === undefined) return undefined;
  const value = env.get(ref[1].toLowerCase());
  if (value === undefined) return undefined;
  if (ref[2] !== undefined) {
    const fieldKey = ref[2].toLowerCase();
    return value.kind === 'record' && Object.hasOwn(value.fields, fieldKey)
      ? value.fields[fieldKey]
      : undefined;
  }
  if (value.kind === 'text') return value.text;
  if (value.kind === 'record') return value.scalar;
  return undefined;
}

/** The items of `ARRAY['a', 'b']` or of an array variable, or undefined. */
function arrayOf(text: string, env: Map<string, Value>): string[] | undefined {
  const trimmed = text.trim();
  const literal = /^array\s*\[([\s\S]*)\]\s*(?:::\s*[a-z_ ]+\[\])?$/i.exec(trimmed);
  if (literal?.[1] !== undefined) {
    const items = splitArgs(literal[1]).map(stringLiteral);
    return items.every((item): item is string => item !== undefined) ? items : undefined;
  }
  const ref = /^([a-z_][a-z0-9_]*)$/i.exec(trimmed);
  const value = ref?.[1] === undefined ? undefined : env.get(ref[1].toLowerCase());
  return value?.kind === 'array' ? value.items : undefined;
}

/** One condition over a catalog candidate, three-valued. */
function judgeCandidate(text: string, candidate: Candidate, env: Map<string, Value>): Tri {
  const inner = unwrap(text);
  const ors = splitAtKeyword(inner, 'or');
  if (ors.length > 1) {
    let result: Tri = false;
    for (const part of ors) {
      const value = judgeCandidate(part, candidate, env);
      if (value === true) return true;
      if (value === undefined) result = undefined;
    }
    return result;
  }
  const ands = splitAtKeyword(inner, 'and');
  if (ands.length > 1) {
    let result: Tri = true;
    for (const part of ands) {
      const value = judgeCandidate(part, candidate, env);
      if (value === false) return false;
      if (value === undefined) result = undefined;
    }
    return result;
  }
  const not = /^not\s+([\s\S]+)$/i.exec(inner);
  if (not?.[1] !== undefined && !/^not\s+(?:like|ilike|in)\b/i.test(inner)) {
    const value = judgeCandidate(not[1], candidate, env);
    return value === undefined ? undefined : !value;
  }
  const column = String.raw`([a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)?(?:::[a-z]+)?)`;
  let match = new RegExp(`^${column}\\s*(=|<>|!=)\\s*any\\s*\\(([\\s\\S]+)\\)$`, 'i').exec(inner);
  if (match !== null) {
    const value = columnValue(match[1] ?? '', candidate);
    const items = arrayOf(match[3] ?? '', env);
    if (value === undefined || items === undefined) return undefined;
    return match[2] === '=' ? items.includes(value) : !items.includes(value);
  }
  match = new RegExp(`^${column}\\s+(not\\s+)?in\\s*\\(([\\s\\S]+)\\)$`, 'i').exec(inner);
  if (match !== null) {
    const value = columnValue(match[1] ?? '', candidate);
    const items = splitArgs(match[3] ?? '').map((item) => scalarOf(item, env));
    if (value === undefined || items.some((item) => item === undefined)) return undefined;
    const found = items.includes(value);
    return match[2] === undefined ? found : !found;
  }
  match = new RegExp(`^${column}\\s+(not\\s+)?(like|ilike)\\s+([\\s\\S]+)$`, 'i').exec(inner);
  if (match !== null) {
    const value = columnValue(match[1] ?? '', candidate);
    const pattern = scalarOf(match[4] ?? '', env);
    if (value === undefined || pattern === undefined) return undefined;
    const hit = matchLike(value, pattern, (match[3] ?? '').toLowerCase() === 'ilike');
    return match[2] === undefined ? hit : !hit;
  }
  match = new RegExp(`^${column}\\s*(=|<>|!=)\\s*([\\s\\S]+)$`, 'i').exec(inner);
  if (match !== null) {
    const value = columnValue(match[1] ?? '', candidate);
    const other = scalarOf(match[3] ?? '', env);
    if (value === undefined || other === undefined) return undefined;
    return match[2] === '=' ? value === other : value !== other;
  }
  return undefined;
}

/** The candidates the catalog named first in a FROM clause lists, or undefined for another source. */
function candidatesOf(from: string, catalog: CatalogView): Candidate[] | undefined {
  const source =
    /\b(pg_catalog\.)?(pg_tables|pg_class|pg_views|pg_proc|pg_policies)\b|\binformation_schema\.tables\b/i.exec(
      from
    );
  if (source === null) return undefined;
  const name = (source[2] ?? 'information_schema.tables').toLowerCase();
  const split = (qualified: string): { schema: string; name: string } => {
    const dot = qualified.indexOf('.');
    return { schema: qualified.slice(0, dot), name: qualified.slice(dot + 1) };
  };
  const tables = [...catalog.tables()].map((t) => ({ ...split(t), kind: 'r' as const }));
  const views = [...catalog.views()].map((v) => ({ ...split(v), kind: 'v' as const }));
  switch (name) {
    case 'pg_tables':
      return tables;
    case 'pg_views':
      return views;
    case 'pg_class':
    case 'information_schema.tables':
      return [...tables, ...views];
    case 'pg_proc':
      return [...new Set(catalog.functions())].map((f) => ({ ...split(f), kind: 'f' as const }));
    case 'pg_policies':
      return [...catalog.policies()].map((p) => ({
        ...split(p.table),
        kind: 'policy' as const,
        policy: p.name,
      }));
    default:
      return undefined;
  }
}

/** The rows a catalog query returns, or undefined when it cannot be answered from the model. */
function catalogRows(
  query: string,
  context: QueryContext
): { scalar: string; fields: Record<string, string> }[] | undefined {
  const blanked = blankLayout(query);
  const select = /^\s*select\s+(?:distinct\s+)?/i.exec(blanked);
  const fromAt = blanked.search(/\bfrom\b/i);
  if (select === null || fromAt < 0) return undefined;
  const whereAt = blanked.search(/\bwhere\b/i);
  const endAt = blanked.search(/\b(?:order\s+by|limit|group\s+by)\b/i);
  const listText = query.slice(select[0].length, fromAt);
  const fromText = query.slice(
    fromAt + 4,
    whereAt < 0 ? (endAt < 0 ? query.length : endAt) : whereAt
  );
  const whereText =
    whereAt < 0
      ? ''
      : query.slice(whereAt + 5, endAt < 0 || endAt < whereAt ? query.length : endAt);
  if (/\(\s*select\b/i.test(blankLayout(fromText))) return undefined;
  const candidates = candidatesOf(fromText, context.catalog);
  if (candidates === undefined) return undefined;
  const items = splitArgs(listText).map((item) => {
    const alias = /\s+as\s+([a-z_][a-z0-9_]*)\s*$/i.exec(item);
    const expr = alias === null ? item.trim() : item.slice(0, alias.index).trim();
    const field = (alias?.[1] ?? expr.replace(/^.*\./, '').replace(/::.*$/, '')).toLowerCase();
    return { expr, field };
  });
  const rows: { scalar: string; fields: Record<string, string> }[] = [];
  for (const candidate of candidates) {
    const keep = whereText.trim() === '' ? true : judgeCandidate(whereText, candidate, context.env);
    if (keep === undefined) return undefined;
    if (!keep) continue;
    const fields: Record<string, string> = {};
    for (const item of items) {
      const value = item.expr === '1' ? '1' : columnValue(item.expr, candidate);
      if (value === undefined) return undefined;
      fields[item.field] = value;
    }
    rows.push({ scalar: Object.values(fields)[0] ?? '', fields });
  }
  return rows;
}

/** The rows a FOR loop's source returns, or undefined. */
function loopRows(
  source: string,
  context: QueryContext
): { scalar: string; fields: Record<string, string> }[] | undefined {
  const text = unwrap(source);
  const blanked = blankLayout(text);
  const values = /^select\s+\*\s+from\s*\(\s*values\b/i.exec(blanked);
  if (values !== null) {
    const open = blanked.indexOf('(');
    const close = closingParen(blanked, open);
    if (close < 0) return undefined;
    const tuplesText = text.slice(open + 1, close).replace(/^\s*values\b/i, '');
    const alias = /^\s*(?:as\s+)?[a-z_][a-z0-9_]*\s*\(([^)]*)\)\s*$/i.exec(text.slice(close + 1));
    if (alias?.[1] === undefined) return undefined;
    const columns = alias[1].split(',').map((column) => column.trim().toLowerCase());
    const rows: { scalar: string; fields: Record<string, string> }[] = [];
    for (const tuple of splitArgs(tuplesText)) {
      const inner = /^\(([\s\S]*)\)$/.exec(tuple.trim());
      if (inner?.[1] === undefined) return undefined;
      const cells = splitArgs(inner[1]).map(stringLiteral);
      const fields: Record<string, string> = {};
      columns.forEach((column, index) => {
        const cell = cells[index];
        if (cell !== undefined) fields[column] = cell;
      });
      rows.push({ scalar: cells[0] ?? '', fields });
    }
    return rows;
  }
  const unnest =
    /^select\s+(?:[a-z_][a-z0-9_]*\s+from\s+)?unnest\s*\(([\s\S]+)\)(?:\s+(?:as\s+)?[a-z_][a-z0-9_]*)?$/i.exec(
      text
    );
  if (unnest?.[1] !== undefined) {
    const items = arrayOf(unnest[1], context.env);
    return items?.map((item) => ({ scalar: item, fields: {} }));
  }
  return catalogRows(text, context);
}

// ---------------------------------------------------------------------------------------------
// The block as a tree.

interface StatementNode {
  type: 'statement';
  raw: string;
  line: number;
}
interface IfNode {
  type: 'if';
  branches: { cond: string; body: Node[] }[];
  otherwise: Node[] | null;
}
interface LoopNode {
  type: 'loop';
  variable: string | null;
  /** `query` for FOR ... IN, `array` for FOREACH ... IN ARRAY, null for a loop with no source. */
  source: { kind: 'query' | 'array'; text: string } | null;
  body: Node[];
  line: number;
}
interface BlockNode {
  type: 'block';
  body: Node[];
}
type Node = StatementNode | IfNode | LoopNode | BlockNode;

class ParseError extends Error {}

/** The position of the first top-level keyword `word` in blanked text at or after `from`. */
function keywordAt(blanked: string, word: string, from = 0): number {
  let depth = 0;
  const re = new RegExp(`^\\b${word}\\b`, 'i');
  for (let i = from; i < blanked.length; i += 1) {
    const c = blanked[i];
    if (c === '(' || c === '[') depth += 1;
    else if (c === ')' || c === ']') depth -= 1;
    else if (depth === 0 && /\s/.test(blanked[i - 1] ?? ' ') && re.test(blanked.slice(i))) return i;
  }
  return -1;
}

interface Parsed {
  declarations: { name: string; init: string | null }[];
  body: Node[];
}

/** Parses a DO body into declarations and a tree of statements, IFs, loops and blocks. */
function parseBody(body: string, bodyLine: number): Parsed {
  const declarations: { name: string; init: string | null }[] = [];
  const root: BlockNode = { type: 'block', body: [] };
  type Frame =
    | { kind: 'block'; node: BlockNode; exception: boolean }
    | { kind: 'if'; node: IfNode; target: Node[] }
    | { kind: 'loop'; node: LoopNode };
  const stack: Frame[] = [];
  let declaring = false;
  let started = false;
  const discard: Node[] = [];
  const target = (): Node[] => {
    const top = stack.at(-1);
    if (top === undefined) return started ? root.body : discard;
    if (top.kind === 'block') return top.exception ? discard : top.node.body;
    if (top.kind === 'if') return top.target;
    return top.node.body;
  };
  for (const fragment of splitStatements(body)) {
    const raw = fragment.raw;
    let offset = 0;
    const lineAt = (index: number): number => {
      let newlines = 0;
      for (let k = 0; k < index; k += 1) if (raw.charCodeAt(k) === 10) newlines += 1;
      return bodyLine + fragment.rawLine - 1 + newlines;
    };
    // Peel the keywords a fragment starts with, then read what is left as one statement.
    for (;;) {
      const rest = raw.slice(offset);
      const blanked = blankLayout(rest);
      const lead = blanked.length - blanked.trimStart().length;
      const head = blanked.slice(lead);
      const at = offset + lead;
      let match: RegExpExecArray | null;
      if (head.trim() === '') break;
      if ((match = /^<<\s*[a-z_][a-z0-9_]*\s*>>/i.exec(head)) !== null) {
        offset = at + match[0].length;
        continue;
      }
      if ((match = /^declare\b/i.exec(head)) !== null) {
        declaring = true;
        offset = at + match[0].length;
        continue;
      }
      if ((match = /^begin\b/i.exec(head)) !== null) {
        declaring = false;
        if (!started && stack.length === 0) started = true;
        else {
          if (stack.length >= MAX_RECURSION_DEPTH) throw new ParseError('nesting');
          const node: BlockNode = { type: 'block', body: [] };
          target().push(node);
          stack.push({ kind: 'block', node, exception: false });
        }
        offset = at + match[0].length;
        continue;
      }
      if (/^exception\b/i.test(head)) {
        const top = stack.at(-1);
        if (top?.kind === 'block') top.exception = true;
        else if (top === undefined) stack.push({ kind: 'block', node: root, exception: true });
        else throw new ParseError('exception');
        // The rest of the fragment (WHEN ... THEN ...) is a handler: skipped.
        break;
      }
      if ((match = /^end\s+if\b/i.exec(head)) !== null) {
        if (stack.at(-1)?.kind !== 'if') throw new ParseError('end if');
        stack.pop();
        offset = at + match[0].length;
        continue;
      }
      if ((match = /^end\s+loop\b/i.exec(head)) !== null) {
        if (stack.at(-1)?.kind !== 'loop') throw new ParseError('end loop');
        stack.pop();
        offset = at + match[0].length;
        continue;
      }
      if (/^end\s+case\b/i.test(head)) throw new ParseError('case');
      if ((match = /^end\b/i.exec(head)) !== null) {
        const top = stack.at(-1);
        if (top !== undefined && top.kind !== 'block') throw new ParseError('end');
        stack.pop();
        offset = at + match[0].length;
        continue;
      }
      if ((match = /^(if|elsif|elseif)\b/i.exec(head)) !== null) {
        const then = keywordAt(head, 'then', match[0].length);
        if (then < 0) throw new ParseError('then');
        const cond = raw.slice(at + match[0].length, at + then).trim();
        if (match[1]?.toLowerCase() === 'if') {
          if (stack.length >= MAX_RECURSION_DEPTH) throw new ParseError('nesting');
          const node: IfNode = { type: 'if', branches: [{ cond, body: [] }], otherwise: null };
          target().push(node);
          stack.push({ kind: 'if', node, target: node.branches[0]?.body ?? [] });
        } else {
          const top = stack.at(-1);
          if (top?.kind !== 'if') throw new ParseError('elsif');
          const branch = { cond, body: [] as Node[] };
          top.node.branches.push(branch);
          top.target = branch.body;
        }
        offset = at + then + 4;
        continue;
      }
      if ((match = /^else\b/i.exec(head)) !== null) {
        const top = stack.at(-1);
        if (top?.kind !== 'if') throw new ParseError('else');
        top.node.otherwise = [];
        top.target = top.node.otherwise;
        offset = at + match[0].length;
        continue;
      }
      if (
        (match = /^(for|foreach)\s+([a-z_][a-z0-9_]*)\s+(?:slice\s+\d+\s+)?in\s+/i.exec(head)) !==
        null
      ) {
        const loopAt = keywordAt(head, 'loop', match[0].length);
        if (loopAt < 0) throw new ParseError('loop');
        let sourceText = raw.slice(at + match[0].length, at + loopAt).trim();
        const foreach = match[1]?.toLowerCase() === 'foreach';
        if (foreach) sourceText = sourceText.replace(/^array\s+/i, '');
        const node: LoopNode = {
          type: 'loop',
          variable: (match[2] ?? '').toLowerCase(),
          source: { kind: foreach ? 'array' : 'query', text: sourceText },
          body: [],
          line: lineAt(at),
        };
        if (stack.length >= MAX_RECURSION_DEPTH) throw new ParseError('nesting');
        target().push(node);
        stack.push({ kind: 'loop', node });
        offset = at + loopAt + 4;
        continue;
      }
      if ((match = /^(?:while\b[\s\S]*?\bloop|loop)\b/i.exec(head)) !== null) {
        if (stack.length >= MAX_RECURSION_DEPTH) throw new ParseError('nesting');
        const node: LoopNode = {
          type: 'loop',
          variable: null,
          source: null,
          body: [],
          line: lineAt(at),
        };
        target().push(node);
        stack.push({ kind: 'loop', node });
        offset = at + match[0].length;
        continue;
      }
      if (/^case\b/i.test(head)) throw new ParseError('case');
      const text = raw.slice(at).trim();
      if (declaring) {
        const declaration =
          /^([a-z_][a-z0-9_]*)\s+(?:constant\s+)?[\s\S]*?(?:(?::=|=|\bdefault\b)\s*([\s\S]*))?$/i.exec(
            text
          );
        if (declaration?.[1] !== undefined)
          declarations.push({ name: declaration[1].toLowerCase(), init: declaration[2] ?? null });
      } else target().push({ type: 'statement', raw: text, line: lineAt(at) });
      break;
    }
  }
  if (stack.some((frame) => frame.kind !== 'block')) throw new ParseError('unclosed');
  return { declarations, body: root.body };
}

// ---------------------------------------------------------------------------------------------
// Running the tree.

/** CONTINUE and EXIT, thrown out of the statements of a loop pass to the loop that runs them. */
class Continue extends Error {}
class Exit extends Error {}

/** The value of an expression assigned to a variable or passed to format(). */
function evaluate(text: string, env: Map<string, Value>, depth = 0): Value | undefined {
  if (depth > MAX_RECURSION_DEPTH) throw new BudgetExceeded('recursion_limit');
  const trimmed = text.trim();
  const literal = stringLiteral(trimmed);
  if (literal !== undefined) {
    if (literal.length > MAX_STRING_LENGTH) throw new BudgetExceeded('string_limit');
    return { kind: 'text', text: literal };
  }
  if (/^-?\d+$/.test(trimmed)) return { kind: 'text', text: trimmed };
  if (/^(true|false)$/i.test(trimmed))
    return { kind: 'bool', value: trimmed.toLowerCase() === 'true' };
  const items = arrayOf(trimmed, env);
  if (items !== undefined) return { kind: 'array', items };
  const ref = /^([a-z_][a-z0-9_]*)(?:\.([a-z_][a-z0-9_]*))?$/i.exec(trimmed);
  if (ref?.[1] !== undefined) {
    const value = env.get(ref[1].toLowerCase());
    if (value === undefined) return undefined;
    if (ref[2] === undefined) return value;
    if (value.kind !== 'record') return undefined;
    const fieldKey = ref[2].toLowerCase();
    const field = Object.hasOwn(value.fields, fieldKey) ? value.fields[fieldKey] : undefined;
    return field === undefined ? undefined : { kind: 'text', text: field };
  }
  const format = /^format\s*\(([\s\S]*)\)$/i.exec(trimmed);
  if (format?.[1] !== undefined) {
    const built = formatted(format[1], env, depth + 1);
    if (built === undefined) return { kind: 'expr' };
    return built.complete ? { kind: 'text', text: built.text } : { kind: 'expr' };
  }
  const concat = splitConcat(trimmed);
  if (concat.length > 1) {
    const parts = concat.map((part) => evaluate(part, env, depth + 1));
    if (parts.every((part): part is { kind: 'text'; text: string } => part?.kind === 'text')) {
      let total = 0;
      for (const part of parts) {
        total += part.text.length;
        if (total > MAX_STRING_LENGTH) throw new BudgetExceeded('string_limit');
      }
      return { kind: 'text', text: parts.map((part) => part.text).join('') };
    }
    return { kind: 'expr' };
  }
  // Any other expression (replace(), a CASE, a function call): built at run time.
  return { kind: 'expr' };
}

/** Splits at top-level `||`. */
function splitConcat(text: string): string[] {
  const blanked = blankLayout(text);
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < blanked.length - 1; i += 1) {
    const c = blanked[i];
    if (c === '(' || c === '[') depth += 1;
    else if (c === ')' || c === ']') depth -= 1;
    else if (depth === 0 && c === '|' && blanked[i + 1] === '|') {
      parts.push(text.slice(start, i));
      start = i + 2;
      i += 1;
    }
  }
  parts.push(text.slice(start));
  return parts.map((part) => part.trim());
}

/**
 * format()'s result from its argument list: complete when every argument was known; an
 * expression argument stands in as RUN_TIME_EXPRESSION, an unknown one as UNKNOWN_NAME.
 */
function formatted(
  argsText: string,
  env: Map<string, Value>,
  depth = 0
): { text: string; complete: boolean } | undefined {
  if (depth > MAX_RECURSION_DEPTH) throw new BudgetExceeded('recursion_limit');
  const args = splitArgs(argsText);
  const template = evaluate(args[0] ?? '', env, depth + 1);
  if (template?.kind !== 'text') return undefined;
  const values = args.slice(1).map((arg) => evaluate(arg, env, depth + 1));
  let next = 0;
  let complete = true;
  let out = '';
  const tpl = template.text;
  const append = (chunk: string): void => {
    if (out.length + chunk.length > MAX_STRING_LENGTH) throw new BudgetExceeded('string_limit');
    out += chunk;
  };
  for (let i = 0; i < tpl.length; i += 1) {
    const c = tpl[i];
    if (c !== '%') {
      append(c ?? '');
      continue;
    }
    const spec = tpl[i + 1];
    i += 1;
    if (spec === '%') {
      append('%');
      continue;
    }
    if (spec !== 'I' && spec !== 's' && spec !== 'L') return undefined;
    const value = values[next];
    next += 1;
    const text =
      value?.kind === 'text' ? value.text : value?.kind === 'record' ? value.scalar : undefined;
    if (text === undefined) {
      complete = false;
      append(value?.kind === 'expr' && spec === 's' ? RUN_TIME_EXPRESSION : UNKNOWN_NAME);
      continue;
    }
    append(spec === 'I' ? quoteIdent(text) : spec === 'L' ? quoteLiteral(text) : text);
  }
  return { text: out, complete };
}

/** A built statement whose names are all known: a run-time expression only inside USING or CHECK. */
function namesKnown(sql: string): boolean {
  if (sql.includes(UNKNOWN_NAME)) return false;
  if (!sql.includes(RUN_TIME_EXPRESSION)) return true;
  const blanked = blankLayout(sql);
  let outside = '';
  let i = 0;
  for (const match of blanked.matchAll(/\b(?:using|with\s+check)\s*\(/gi)) {
    const open = match.index + match[0].length - 1;
    if (open < i) continue;
    outside += sql.slice(i, open);
    const close = closingParen(blanked, open);
    i = close < 0 ? sql.length : close + 1;
  }
  outside += sql.slice(i);
  return !outside.includes(RUN_TIME_EXPRESSION);
}

interface RunContext extends QueryContext {
  apply: (sql: string, line: number) => void;
  result: DoBlockResult;
  /** Relevant sites already counted (a loop runs its body many times). */
  counted: Set<string>;
  steps: number;
  depth: number;
}

function tickStep(context: RunContext): void {
  context.steps += 1;
  if (context.steps > MAX_STEPS) throw new BudgetExceeded('step_limit');
}

/** A condition in IF or CONTINUE WHEN, three-valued. */
function condition(text: string, context: RunContext, depth = 0): Tri {
  if (depth > MAX_RECURSION_DEPTH) throw new BudgetExceeded('recursion_limit');
  tickStep(context);
  const inner = unwrap(text);
  const ors = splitAtKeyword(inner, 'or');
  if (ors.length > 1) {
    let result: Tri = false;
    for (const part of ors) {
      const value = condition(part, context, depth + 1);
      if (value === true) return true;
      if (value === undefined) result = undefined;
    }
    return result;
  }
  const ands = splitAtKeyword(inner, 'and');
  if (ands.length > 1) {
    let result: Tri = true;
    for (const part of ands) {
      const value = condition(part, context, depth + 1);
      if (value === false) return false;
      if (value === undefined) result = undefined;
    }
    return result;
  }
  const not = /^not\s+([\s\S]+)$/i.exec(inner);
  if (not?.[1] !== undefined) {
    const value = condition(not[1], context, depth + 1);
    return value === undefined ? undefined : !value;
  }
  const exists = /^exists\s*\(([\s\S]+)\)$/i.exec(inner);
  if (exists?.[1] !== undefined) {
    const rows = catalogRows(exists[1], context);
    return rows === undefined ? undefined : rows.length > 0;
  }
  const regclass = /^to_regclass\s*\(([\s\S]+)\)\s+is\s+(not\s+)?null$/i.exec(inner);
  if (regclass?.[1] !== undefined) {
    const name = evaluate(regclass[1], context.env);
    if (name?.kind !== 'text') return undefined;
    const qualified = name.text.includes('.') ? name.text : `public.${name.text}`;
    const known = new Set([...context.catalog.tables(), ...context.catalog.views()]);
    const missing = !known.has(qualified.replaceAll('"', ''));
    return regclass[2] === undefined ? missing : !missing;
  }
  const compare = /^([\s\S]+?)\s*(=|<>|!=)\s*([\s\S]+)$/.exec(inner);
  if (compare !== null) {
    const left = scalarOf(compare[1] ?? '', context.env);
    const right = scalarOf(compare[3] ?? '', context.env);
    if (left === undefined || right === undefined) return undefined;
    return compare[2] === '=' ? left === right : left !== right;
  }
  const inList = /^([\s\S]+?)\s+(not\s+)?in\s*\(([\s\S]+)\)$/i.exec(inner);
  if (inList !== null) {
    const left = scalarOf(inList[1] ?? '', context.env);
    const items = splitArgs(inList[3] ?? '').map((item) => scalarOf(item, context.env));
    if (left === undefined || items.some((item) => item === undefined)) return undefined;
    return inList[2] === undefined ? items.includes(left) : !items.includes(left);
  }
  const value = evaluate(inner, context.env);
  return value?.kind === 'bool' ? value.value : undefined;
}

/** The objects a statement names after ON, TABLE, VIEW, FUNCTION or PROCEDURE, qualified. */
export function statementObjects(sql: string): string[] {
  const names = new Set<string>();
  const ident = String.raw`(?:"(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_$]*)`;
  const qname = String.raw`${ident}(?:\s*\.\s*${ident})?`;
  for (const match of blankLayout(sql).matchAll(
    new RegExp(
      String.raw`\b(?:on(?:\s+table)?|table|view|function|procedure)\s+(?:if\s+(?:not\s+)?exists\s+)?(?:only\s+)?(${qname})`,
      'gi'
    )
  )) {
    const parts = (match[1] ?? '').match(new RegExp(ident, 'g')) ?? [];
    const unquote = (part: string): string =>
      part.startsWith('"') ? part.slice(1, -1).replaceAll('""', '"') : part.toLowerCase();
    const name =
      parts.length >= 2
        ? `${unquote(parts[0] ?? '')}.${unquote(parts[1] ?? '')}`
        : `public.${unquote(parts[0] ?? '')}`;
    if (!name.includes(UNKNOWN_NAME) && !['public.if', 'public.all'].includes(name))
      names.add(name);
  }
  return [...names];
}

/** Records a relevant statement as unresolved, once per site. */
function unresolved(
  context: RunContext,
  line: number,
  reason: string,
  kinds: string[],
  sql: string
): void {
  const names = statementObjects(sql);
  const existing = context.result.unresolved.find((part) => part.line === line);
  if (existing !== undefined) {
    for (const kind of kinds) if (!existing.kinds.includes(kind)) existing.kinds.push(kind);
    for (const name of names) if (!existing.names.includes(name)) existing.names.push(name);
    return;
  }
  context.result.unresolved.push({ line, reason, kinds: [...kinds], names });
}

function countSite(context: RunContext, line: number, raw: string): void {
  const key = `${line}:${raw.slice(0, 40)}`;
  if (context.counted.has(key)) return;
  context.counted.add(key);
  context.result.relevant += 1;
}

/** The SQL an EXECUTE runs, its template, and whether every part of it is known. */
function executed(
  raw: string,
  env: Map<string, Value>
): { sql: string | undefined; template: string; known: boolean } {
  let body = raw.replace(/^execute\s+/i, '');
  // A trailing INTO or USING clause (outside the format call and its strings) is not the SQL.
  const blanked = ` ${blankLayout(body)}`;
  const cuts = [keywordAt(blanked, 'into'), keywordAt(blanked, 'using')].filter((at) => at > 0);
  if (cuts.length > 0) body = body.slice(0, Math.min(...cuts) - 1);
  body = body.trim();
  const format = /^format\s*\(([\s\S]*)\)$/i.exec(body);
  if (format?.[1] !== undefined) {
    const args = splitArgs(format[1]);
    const template = evaluate(args[0] ?? '', env);
    const built = formatted(format[1], env);
    const text = template?.kind === 'text' ? template.text : '';
    if (built === undefined) return { sql: undefined, template: text, known: false };
    return { sql: built.text, template: text, known: namesKnown(built.text) };
  }
  const value = evaluate(body, env);
  if (value?.kind === 'text') return { sql: value.text, template: value.text, known: true };
  return { sql: undefined, template: '', known: false };
}

/**
 * Runs `nodes`. `doubt` is null while every condition and loop around them was answered, and
 * otherwise says why they may run or not (`condition`, `loop_source`): then nothing is applied.
 */
function run(nodes: readonly Node[], context: RunContext, doubt: string | null): void {
  context.depth += 1;
  if (context.depth > MAX_RECURSION_DEPTH) {
    context.depth -= 1;
    throw new BudgetExceeded('recursion_limit');
  }
  const { env } = context;
  const certain = doubt === null;
  try {
    for (const node of nodes) {
      tickStep(context);
      if (node.type === 'block') {
        run(node.body, context, doubt);
        continue;
      }
      if (node.type === 'if') {
        let settled = false;
        let branchDoubt = doubt;
        for (const branch of node.branches) {
          const value = condition(branch.cond, context);
          if (value === false) continue;
          if (value === true && branchDoubt === null) {
            run(branch.body, context, null);
            settled = true;
            break;
          }
          // Not known, or after a branch that was not known: it may run, or not.
          branchDoubt ??= 'condition';
          run(branch.body, context, branchDoubt);
        }
        if (!settled && node.otherwise !== null) run(node.otherwise, context, branchDoubt);
        continue;
      }
      if (node.type === 'loop') {
        const rows =
          node.source === null
            ? undefined
            : node.source.kind === 'array'
              ? arrayOf(node.source.text, env)?.map((item) => ({ scalar: item, fields: {} }))
              : loopRows(node.source.text, context);
        if (rows === undefined || node.variable === null) {
          if (node.variable !== null) env.delete(node.variable);
          run(node.body, context, doubt ?? 'loop_source');
          continue;
        }
        for (const row of rows) {
          tickStep(context);
          env.set(node.variable, { kind: 'record', scalar: row.scalar, fields: row.fields });
          try {
            run(node.body, context, doubt);
          } catch (signal) {
            if (signal instanceof Continue) continue;
            if (signal instanceof Exit) break;
            throw signal;
          }
        }
        continue;
      }
      const raw = node.raw;
      const blanked = blankLayout(raw).trim();
      let match: RegExpExecArray | null;
      if ((match = /^continue(?:\s+when\s+([\s\S]+))?$/i.exec(blanked)) !== null) {
        const when =
          match[1] === undefined
            ? true
            : condition(raw.replace(/^continue\s+when\s+/i, ''), context);
        if (when === true && certain) throw new Continue();
        continue;
      }
      if ((match = /^exit(?:\s+when\s+([\s\S]+))?$/i.exec(blanked)) !== null) {
        const when =
          match[1] === undefined ? true : condition(raw.replace(/^exit\s+when\s+/i, ''), context);
        if (when === true && certain) throw new Exit();
        continue;
      }
      if (
        (match = /^([a-z_][a-z0-9_]*)\s*:?=\s*/i.exec(blanked)) !== null &&
        !/^execute\b/i.test(blanked)
      ) {
        const name = (match[1] ?? '').toLowerCase();
        const value = certain ? evaluate(raw.slice(match[0].length), env) : undefined;
        if (value === undefined) env.delete(name);
        else env.set(name, value);
        continue;
      }
      const into = /^select\s+([\s\S]+?)\s+into\s+(?:strict\s+)?([a-z_][a-z0-9_]*)\s*$/i.exec(
        raw.trim()
      );
      if (into !== null || /^select\b/i.test(blanked)) {
        const name = into?.[2]?.toLowerCase();
        if (name === undefined) continue;
        const exists = /^exists\s*\(([\s\S]+)\)$/i.exec((into?.[1] ?? '').trim());
        const rows =
          certain && exists?.[1] !== undefined ? catalogRows(exists[1], context) : undefined;
        if (rows === undefined) env.delete(name);
        else env.set(name, { kind: 'bool', value: rows.length > 0 });
        continue;
      }
      if (/^execute\b/i.test(blanked)) {
        const built = executed(raw, env);
        const relevant =
          RELEVANT.test(built.template.trim()) ||
          (built.sql !== undefined && RELEVANT.test(built.sql.trim()));
        if (!relevant) {
          // A statement the model does not read (a trigger, a publication), or one it cannot see.
          if (built.template === '' && built.sql === undefined)
            unresolved(context, node.line, 'execute_unknown', ['statement'], '');
          continue;
        }
        countSite(context, node.line, raw);
        if (!certain || !built.known || built.sql === undefined) {
          unresolved(
            context,
            node.line,
            doubt ?? 'name_unknown',
            [kindOf(built.template)],
            built.sql ?? ''
          );
          continue;
        }
        context.apply(built.sql, node.line);
        context.result.applied += 1;
        continue;
      }
      if (RELEVANT.test(blanked)) {
        countSite(context, node.line, raw);
        if (!certain) {
          unresolved(context, node.line, doubt ?? 'condition', [kindOf(blanked)], raw);
          continue;
        }
        context.apply(raw, node.line);
        context.result.applied += 1;
      }
    }
  } finally {
    context.depth -= 1;
  }
}

/**
 * Runs one DO statement (`raw`, starting on file line `rawLine`) against the model: each resolved
 * statement is handed to `apply` with its file line, in order. Returns what it held and what it
 * could not follow.
 */
export function runDoBlock(
  raw: string,
  rawLine: number,
  catalog: CatalogView,
  apply: (sql: string, line: number) => void
): DoBlockResult {
  const result: DoBlockResult = { relevant: 0, applied: 0, unresolved: [] };
  const blanked = blankLayout(raw);
  const open = /\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(blanked);
  if (open === null) return result;
  const start = open.index + open[0].length;
  const close = raw.indexOf(open[0], start);
  const body = stripComments(raw.slice(start, close < 0 ? raw.length : close));
  const outside = blanked.slice(0, open.index) + blanked.slice(close < 0 ? raw.length : close);
  const language = /\blanguage\s+([a-z_]+)/i.exec(outside);
  if (language?.[1] !== undefined && language[1].toLowerCase() !== 'plpgsql') return result;
  let newlines = 0;
  for (let k = 0; k < start; k += 1) if (raw.charCodeAt(k) === 10) newlines += 1;
  const bodyLine = rawLine + newlines;
  let parsed: Parsed;
  try {
    parsed = parseBody(body, bodyLine);
  } catch {
    // A shape this reader does not follow: what it would have run is not known.
    const kinds = [
      ...new Set(
        [...body.matchAll(new RegExp(RELEVANT.source.slice(1), 'gi'))].map((m) => kindOf(m[0]))
      ),
    ];
    if (kinds.length > 0) {
      result.relevant = 1;
      result.unresolved.push({
        line: rawLine,
        reason: 'parse',
        kinds,
        names: statementObjects(body),
      });
    }
    return result;
  }
  const env = new Map<string, Value>();
  const context: RunContext = {
    catalog,
    env,
    apply,
    result,
    counted: new Set(),
    steps: 0,
    depth: 0,
  };
  try {
    for (const declaration of parsed.declarations) {
      tickStep(context);
      if (declaration.init === null) continue;
      const value = evaluate(declaration.init, env);
      if (value !== undefined) env.set(declaration.name, value);
    }
    run(parsed.body, context, null);
  } catch (signal) {
    if (signal instanceof BudgetExceeded) {
      const kinds = [
        ...new Set(
          [...body.matchAll(new RegExp(RELEVANT.source.slice(1), 'gi'))].map((m) => kindOf(m[0]))
        ),
      ];
      result.relevant = Math.max(result.relevant, 1);
      unresolved(
        context,
        rawLine,
        'budget',
        kinds.length > 0 ? kinds : ['statement'],
        body.slice(0, 4_000)
      );
      return result;
    }
    if (!(signal instanceof Continue) && !(signal instanceof Exit)) throw signal;
  }
  return result;
}

/** Names a block names in string literals, qualified (public when bare). */
export function literalNames(raw: string): string[] {
  const names = new Set<string>();
  for (const literal of raw.matchAll(
    /'([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)(?:\([^')]*\))?'/g
  )) {
    const name = literal[1] ?? '';
    names.add(name.includes('.') ? name.toLowerCase() : `public.${name.toLowerCase()}`);
  }
  return [...names];
}

/** `sql` with its comments made spaces (newlines kept), strings and dollar quotes as written. */
export function stripComments(sql: string): string {
  const spaces = (text: string): string => text.replace(/[^\n]/g, ' ');
  let out = '';
  let i = 0;
  const n = sql.length;
  while (i < n) {
    const c = sql[i] ?? '';
    const next = sql[i + 1] ?? '';
    if (c === '-' && next === '-') {
      const end = sql.indexOf('\n', i);
      const stop = end < 0 ? n : end;
      out += spaces(sql.slice(i, stop));
      i = stop;
      continue;
    }
    if (c === '/' && next === '*') {
      let depth = 1;
      let k = i + 2;
      while (k < n && depth > 0) {
        if (sql[k] === '/' && sql[k + 1] === '*') {
          depth += 1;
          k += 2;
        } else if (sql[k] === '*' && sql[k + 1] === '/') {
          depth -= 1;
          k += 2;
        } else k += 1;
      }
      out += spaces(sql.slice(i, k));
      i = k;
      continue;
    }
    if (c === "'") {
      let k = i + 1;
      while (k < n) {
        if (sql[k] === "'" && sql[k + 1] === "'") k += 2;
        else if (sql[k] === "'") break;
        else k += 1;
      }
      out += sql.slice(i, k + 1);
      i = k + 1;
      continue;
    }
    if (c === '$' && !/[A-Za-z0-9_]/.test(sql[i - 1] ?? '')) {
      const tag = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(sql.slice(i, i + 66));
      if (tag !== null) {
        const close = sql.indexOf(tag[0], i + tag[0].length);
        const stop = close < 0 ? n : close + tag[0].length;
        out += sql.slice(i, stop);
        i = stop;
        continue;
      }
    }
    out += c;
    i += 1;
  }
  return out;
}

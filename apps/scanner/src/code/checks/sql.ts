// A small SQL reader for the Supabase checks: it splits a migration into statements and gives each
// one with its comments, string literals and dollar-quoted bodies blanked out, so a pattern that
// looks for `security definer` or `using (true)` never matches text inside a function body, a
// string or a comment. It is not a parser: the checks match regular expressions against the
// blanked statement, and each check says where that is a heuristic.

export interface Statement {
  /**
   * The statement with comments removed, string literals and dollar-quoted bodies emptied ('' and
   * $$ $$), runs of whitespace made one space, and no trailing semicolon. Double-quoted
   * identifiers are kept as written.
   */
  text: string;
  /** The statement as written, strings and bodies included (for the one check that reads them). */
  raw: string;
  /** The 1-based line the statement starts on. */
  line: number;
  /** The 1-based line `raw` starts on (a comment before the statement is part of `raw`). */
  rawLine: number;
}

/** Splits `sql` into statements at semicolons outside strings, comments and dollar quotes. */
export function splitStatements(sql: string): Statement[] {
  const statements: Statement[] = [];
  let out = '';
  let line = 1;
  let startLine = 0;
  let startIndex = 0;
  // Newlines counted so far from the start of `sql`, for rawLine (counted forward only).
  let countedTo = 0;
  let countedLines = 1;
  const lineAt = (index: number): number => {
    for (; countedTo < index; countedTo += 1)
      if (sql.charCodeAt(countedTo) === 10) countedLines += 1;
    return countedLines;
  };
  const push = (text: string): void => {
    if (startLine === 0 && text.trim() !== '') startLine = line;
    out += text;
  };
  const flush = (end: number): void => {
    const text = out.replace(/\s+/g, ' ').trim();
    if (text !== '') {
      const slice = sql.slice(startIndex, end);
      const lead = slice.length - slice.trimStart().length;
      const rawLine = lineAt(startIndex + lead);
      statements.push({
        text,
        raw: slice.trim(),
        line: startLine === 0 ? line : startLine,
        rawLine,
      });
    }
    out = '';
    startLine = 0;
    startIndex = end + 1;
  };
  let i = 0;
  const n = sql.length;
  const countLines = (from: number, to: number): void => {
    for (let k = from; k < to; k += 1) if (sql.charCodeAt(k) === 10) line += 1;
  };
  while (i < n) {
    const c = sql[i] ?? '';
    const next = sql[i + 1] ?? '';
    if (c === '-' && next === '-') {
      const end = sql.indexOf('\n', i);
      const stop = end < 0 ? n : end;
      push(' ');
      i = stop;
      continue;
    }
    if (c === '/' && next === '*') {
      // Block comments nest in PostgreSQL.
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
      countLines(i, k);
      push(' ');
      i = k;
      continue;
    }
    if (c === "'") {
      // E'...' strings take backslash escapes; every string takes '' for a quote.
      const escapes =
        i > 0 && /[eE]/.test(sql[i - 1] ?? '') && !/[A-Za-z0-9_]/.test(sql[i - 2] ?? '');
      let k = i + 1;
      while (k < n) {
        if (escapes && sql[k] === '\\') {
          k += 2;
          continue;
        }
        if (sql[k] === "'") {
          if (sql[k + 1] === "'") {
            k += 2;
            continue;
          }
          break;
        }
        k += 1;
      }
      push("''");
      countLines(i, k + 1);
      i = k + 1;
      continue;
    }
    if (c === '"') {
      let k = i + 1;
      while (k < n) {
        if (sql[k] === '"') {
          if (sql[k + 1] === '"') {
            k += 2;
            continue;
          }
          break;
        }
        k += 1;
      }
      push(sql.slice(i, k + 1));
      countLines(i, k + 1);
      i = k + 1;
      continue;
    }
    if (c === '$' && !/[A-Za-z0-9_]/.test(sql[i - 1] ?? '')) {
      const tag = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(sql.slice(i, i + 66));
      if (tag !== null) {
        const close = sql.indexOf(tag[0], i + tag[0].length);
        const stop = close < 0 ? n : close + tag[0].length;
        push(' $$ $$ ');
        countLines(i, stop);
        i = stop;
        continue;
      }
    }
    if (c === ';') {
      flush(i);
      i += 1;
      continue;
    }
    if (c === '\n') line += 1;
    push(c);
    i += 1;
  }
  flush(n);
  return statements;
}

/** An identifier, quoted or not. */
export const IDENT = String.raw`(?:"(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_$]*)`;
/** A name with an optional schema. */
export const QNAME = String.raw`${IDENT}(?:\s*\.\s*${IDENT})?`;

/** The longest identifier PostgreSQL keeps (NAMEDATALEN - 1 bytes); a longer one is cut. */
export const IDENTIFIER_MAX = 63;

/**
 * One identifier as PostgreSQL resolves it: unquoted folded to lower case, quoted kept, and cut to
 * 63 bytes as the server cuts it (a cut never splits a character).
 */
export function identifier(text: string): string {
  const trimmed = text.trim();
  const name =
    trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2
      ? trimmed.slice(1, -1).replaceAll('""', '"')
      : trimmed.toLowerCase();
  if (Buffer.byteLength(name) <= IDENTIFIER_MAX) return name;
  let cut = '';
  for (const char of name) {
    if (Buffer.byteLength(cut + char) > IDENTIFIER_MAX) break;
    cut += char;
  }
  return cut;
}

/** A possibly schema-qualified name as `schema.name`, in schema public when none is given. */
export function qualifiedName(text: string): string {
  const parts = text.match(new RegExp(IDENT, 'g')) ?? [];
  if (parts.length >= 2) return `${identifier(parts[0] ?? '')}.${identifier(parts[1] ?? '')}`;
  return `public.${identifier(parts[0] ?? '')}`;
}

/** Splits a comma-separated list at the top level (not inside parentheses). */
export function splitTopLevel(text: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let current = '';
  for (const c of text) {
    if (c === '(') depth += 1;
    if (c === ')') depth = Math.max(0, depth - 1);
    if (c === ',' && depth === 0) {
      parts.push(current.trim());
      current = '';
    } else current += c;
  }
  if (current.trim() !== '') parts.push(current.trim());
  return parts;
}

/** `text` with every character but a newline made a space. */
function spaces(text: string): string {
  return text.replace(/[^\n]/g, ' ');
}

/**
 * `sql` with comments and the contents of string literals and dollar-quoted strings made spaces,
 * keeping every newline and the length, so a match in the result has the same offset and line in
 * `sql`. For reading a function body: quote and dollar delimiters stay, double-quoted identifiers
 * are kept as written.
 */
export function blankLayout(sql: string): string {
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
      const escapes =
        i > 0 && /[eE]/.test(sql[i - 1] ?? '') && !/[A-Za-z0-9_]/.test(sql[i - 2] ?? '');
      let k = i + 1;
      while (k < n) {
        if (escapes && sql[k] === '\\') {
          k += 2;
          continue;
        }
        if (sql[k] === "'") {
          if (sql[k + 1] === "'") {
            k += 2;
            continue;
          }
          break;
        }
        k += 1;
      }
      const stop = Math.min(k + 1, n);
      out += `'${spaces(sql.slice(i + 1, stop - 1))}${stop - 1 > i ? "'" : ''}`;
      i = stop;
      continue;
    }
    if (c === '$' && !/[A-Za-z0-9_]/.test(sql[i - 1] ?? '')) {
      const tag = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(sql.slice(i, i + 66));
      if (tag !== null) {
        const close = sql.indexOf(tag[0], i + tag[0].length);
        const stop = close < 0 ? n : close + tag[0].length;
        const inner = sql.slice(i + tag[0].length, close < 0 ? n : close);
        out += `${tag[0]}${spaces(inner)}${close < 0 ? '' : tag[0]}`;
        i = stop;
        continue;
      }
    }
    out += c;
    i += 1;
  }
  return out;
}

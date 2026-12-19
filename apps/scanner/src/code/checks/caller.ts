// One definition of "this edge function checks its caller", read from its entry file and the
// modules it imports by a relative path (one level), used by the verify_jwt check and by the graph.
//
// A function checks its caller when its code shows one of the known authentication calls
// (AUTH_MARKERS: a user token read, a JWT or signature verified, a shared secret compared in
// constant time, a password hash compared, a helper named like authenticateX), an API key lookup
// (resolveApiKey and the like), or, by structure:
// - a credential is taken from the request: a header other than the ones every browser or proxy
//   sets (origin, content type, addresses), a query parameter, or a field of the parsed body;
// - it is compared with a configured value, in constant time (a helper or an inline loop that
//   accumulates XOR over digests, timingSafeEqual) or with ===, !==, == or !=, or it (or a value
//   derived from it, such as its hash) is passed to a call that can refuse it;
// - the same function then answers 401 or 403, and no service-role call that acts on the request
//   runs before that answer in that function. A call whose name says it counts a rate limit or
//   writes a log may come first (a name heuristic), as may the call the credential is passed to.
// A helper the handler calls (local, or in a module it imports) whose body does all of this counts,
// the way a shared authorizeDispatch(req, secret) does; a helper that is imported and never called
// does not. A credential compared with ===, !== or == still counts, and is reported on its own
// (supabase-secret-compare): such a comparison is not constant time.
//
// Phase 6E (R28): where the gateway verifies the JWT (verify_jwt = true; the graph passes the
// setting, the verify_jwt check never does), the Authorization header that reaches the code is a
// verified token, so requiring it binds the caller. A function of the entry file that answers 401 or
// 403 when the token is missing, before any service-role call that acts on the request, checks its
// caller when the value it tests is:
// - `session header`: the Authorization header read in that function (`x = req.headers.get(...)`);
// - `session helper`: what a function imported from a module under functions/_shared returns (one
//   level: that module's function by the same name must read the Authorization header itself);
//   called as `name(...)` or as `deps.name(...)` (when a codebase injects helpers through a defaults
//   object, so the last name of the call is matched to the import).
// The test is the refusal's own condition: `!x`, `x === null`, `x == null` or `x === undefined`. A
// helper whose result is ignored, a refusal after the first acting service-role call, a helper
// outside _shared, and any function whose gateway does not verify the JWT do not count.

/** Calls that show an authentication step outright (the verify_jwt check's list since phase 2). */
export const AUTH_MARKERS: readonly RegExp[] = [
  /\.auth\.getUser\s*\(/,
  /\bgetClaims\s*\(/,
  /\bjwtVerify\s*\(/,
  /\bverifyJwt\s*\(|\bverifyJWT\s*\(/,
  /\bconstructEvent(?:Async)?\s*\(/,
  /\bcrypto\.subtle\.verify\s*\(/,
  /\btimingSafeEqual\s*\(/,
  /\bbcrypt\.compare(?:Sync)?\s*\(|\bcompareSync\s*\(/,
  /\bverify[A-Z][A-Za-z0-9]*(?:Token|Signature|Secret|Credential|Key|Jwt|JWT|Password)\s*\(/,
  /\bauthenticate[A-Za-z0-9]*\s*\(/,
  /\brequire[A-Za-z0-9]*Auth[A-Za-z0-9]*\s*\(/,
];

/** An API key lookup: how desktop and agent edge functions authenticate. */
export const API_KEY_MARKER = /\bresolve(?:Api|Agent)?Key\w*\s*\(/;

/** Headers a caller that is not a browser sets to anything, or that carry no credential. */
const NOT_CREDENTIAL_HEADERS = new Set([
  'origin',
  'referer',
  'host',
  'content-type',
  'content-length',
  'content-encoding',
  'accept',
  'accept-language',
  'accept-encoding',
  'user-agent',
  'upgrade',
  'connection',
  'cf-connecting-ip',
  'x-forwarded-for',
  'x-forwarded-proto',
  'x-forwarded-host',
  'x-real-ip',
  'x-request-id',
  'range',
  'if-none-match',
  'cache-control',
  'sec-fetch-mode',
  'sec-fetch-site',
]);

/** A service-role call that may come before the check: a rate limit or a log write, by name. */
const MAY_COME_FIRST = /(rate_?limit|ratelimit|throttle|_log\b|\blog_|audit|record_attempt)/i;

export interface Module {
  file: string;
  text: string;
}

export interface CallerOptions {
  /** The gateway verifies the JWT (verify_jwt = true), so the Authorization header is verified. */
  gatewayVerifiesJwt?: boolean;
}

/** `relative` resolved against the folder of `base`, or undefined when it climbs out of the tree. */
export function joinPath(base: string, relative: string): string | undefined {
  const parts = base.split('/').slice(0, -1);
  for (const segment of relative.split('/')) {
    if (segment === '.' || segment === '') continue;
    if (segment === '..') {
      if (parts.length === 0) return undefined;
      parts.pop();
    } else parts.push(segment);
  }
  return parts.join('/');
}

export interface CallerCheck {
  checks: boolean;
  /** How: marker, api_key, or structure (header, query or body; compare or consume). */
  how: string | null;
  /** Where the deciding step was read: the marker's line, or the 401/403 answer. */
  file: string | null;
  line: number | null;
  /** A credential compared with ===, !==, == or != on the way to the answer, where it was. */
  weakCompare: { file: string; line: number } | null;
}

interface FunctionRange {
  name: string | null;
  start: number;
  bodyStart: number;
  end: number;
}

const lineOf = (text: string, index: number): number => text.slice(0, index).split('\n').length;

/**
 * The text with string, template and comment contents made spaces (same length), so a brace or a
 * keyword inside them is not read. Quotes stay.
 */
function blankCode(text: string): string {
  let out = '';
  let i = 0;
  while (i < text.length) {
    const c = text[i] ?? '';
    const next = text[i + 1] ?? '';
    if (c === '/' && next === '/') {
      const end = text.indexOf('\n', i);
      const stop = end < 0 ? text.length : end;
      out += ' '.repeat(stop - i);
      i = stop;
      continue;
    }
    if (c === '/' && next === '*') {
      const end = text.indexOf('*/', i + 2);
      const stop = end < 0 ? text.length : end + 2;
      out += text.slice(i, stop).replace(/[^\n]/g, ' ');
      i = stop;
      continue;
    }
    if (c === '/' && regexCanStart(out)) {
      // A regular expression literal: its contents (quotes, braces) are not code.
      let k = i + 1;
      let inClass = false;
      while (k < text.length && text[k] !== '\n') {
        if (text[k] === '\\') k += 1;
        else if (text[k] === '[') inClass = true;
        else if (text[k] === ']') inClass = false;
        else if (text[k] === '/' && !inClass) break;
        k += 1;
      }
      if (k < text.length && text[k] === '/') {
        out += '/' + ' '.repeat(k - i - 1) + '/';
        i = k + 1;
        continue;
      }
    }
    if (c === "'" || c === '"' || c === '`') {
      let k = i + 1;
      while (k < text.length && text[k] !== c) {
        if (text[k] === '\\') k += 1;
        else if (c !== '`' && text[k] === '\n') break;
        k += 1;
      }
      out += c + text.slice(i + 1, k).replace(/[^\n]/g, ' ') + (k < text.length ? c : '');
      i = k + 1;
      continue;
    }
    out += c;
    i += 1;
  }
  return out;
}

/** Whether a `/` after `before` starts a regular expression (not a division). */
function regexCanStart(before: string): boolean {
  const trimmed = before.trimEnd();
  if (trimmed === '') return true;
  if (/(?:^|[^A-Za-z0-9_$])(?:return|typeof|case|of|in|void|throw|new|delete)$/.test(trimmed))
    return true;
  return /[(,=:[!&|?{};+\-*%<>~^]$/.test(trimmed);
}

const escapeRegex = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** The functions of a module: named functions, arrow functions bound to a name, anonymous arrows. */
function functionsOf(blanked: string): FunctionRange[] {
  const ranges: FunctionRange[] = [];
  const starts: { name: string | null; at: number; open: number }[] = [];
  const patterns: RegExp[] = [
    /\b(?:async\s+)?function\s*\*?\s*([A-Za-z0-9_$]*)\s*(?:<[^>]{0,200}>)?\s*\(/g,
    /\b(?:const|let|var)\s+([A-Za-z0-9_$]+)\s*(?::[^=]{0,200})?=\s*(?:async\s*)?(?:\(|[A-Za-z0-9_$]+\s*=>)/g,
    /(?<![A-Za-z0-9_$])([A-Za-z0-9_$]{1,100})\s*\([^()]{0,300}(?:\([^()]{0,150}\)[^()]{0,300}){0,20}\)\s*(?::[^{=;]{0,200})?\{/g,
    /(?:async\s*)?\([^()]{0,300}(?:\([^()]{0,150}\)[^()]{0,300}){0,20}\)\s*(?::[^{=;]{0,200})?=>\s*\{/g,
  ];
  for (const [index, pattern] of patterns.entries()) {
    for (const match of blanked.matchAll(pattern)) {
      const name = index === 3 ? null : match[1] === undefined || match[1] === '' ? null : match[1];
      // A method shorthand (`name(args) {`) only when the word is not a keyword.
      if (index === 2 && /^(if|for|while|switch|catch|function|return)$/.test(name ?? '')) continue;
      const open = blanked.indexOf('{', match.index + match[0].length - (index >= 2 ? 1 : 0));
      if (open < 0) continue;
      // The body must start right after the signature (or after `=>`).
      const between = blanked.slice(match.index + match[0].length - (index >= 2 ? 1 : 0), open);
      if (index < 2 && !/^[^;{}]*$/.test(between)) continue;
      starts.push({ name, at: match.index, open });
    }
  }
  for (const start of starts) {
    let depth = 0;
    let end = -1;
    for (let k = start.open; k < blanked.length; k += 1) {
      if (blanked[k] === '{') depth += 1;
      else if (blanked[k] === '}') {
        depth -= 1;
        if (depth === 0) {
          end = k;
          break;
        }
      }
    }
    if (end > start.open)
      ranges.push({ name: start.name, start: start.at, bodyStart: start.open, end });
  }
  return ranges;
}

/** The innermost function whose body holds `index`. */
function enclosing(ranges: readonly FunctionRange[], index: number): FunctionRange | undefined {
  let best: FunctionRange | undefined;
  for (const range of ranges) {
    if (range.bodyStart < index && index < range.end) {
      if (best === undefined || range.bodyStart > best.bodyStart) best = range;
    }
  }
  return best;
}

/** The innermost named function whose declaration or body holds `index`. */
function enclosingNamed(
  ranges: readonly FunctionRange[],
  index: number
): FunctionRange | undefined {
  let best: FunctionRange | undefined;
  for (const range of ranges) {
    if (range.name !== null && range.start <= index && index < range.end) {
      if (best === undefined || range.start > best.start) best = range;
    }
  }
  return best;
}

/** Where a function answers 401 or 403. */
const REFUSAL =
  /\bstatus\s*:\s*40[13]\b|[,(]\s*40[13]\s*[,)]|\b(?:unauthorized|forbidden)\s*\(|status\s*=\s*40[13]\b/gi;

/**
 * Whether `headers.get(arg)` reads a credential: a header named by a literal, or by a constant the
 * module sets to one, that is not one every browser or proxy sets; a name not known counts.
 */
function isCredentialHeader(arg: string, moduleText: string): boolean {
  const trimmed = arg.trim();
  const literal = /^['"`]([A-Za-z0-9-]+)['"`]$/.exec(trimmed)?.[1];
  const constant = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(trimmed)
    ? new RegExp(`\\bconst\\s+${escapeRegex(trimmed)}\\s*=\\s*['"\`]([A-Za-z0-9-]+)['"\`]`).exec(
        moduleText
      )?.[1]
    : undefined;
  const name = literal ?? constant;
  return name === undefined || !NOT_CREDENTIAL_HEADERS.has(name.toLowerCase());
}

/** Whether `expr` reads a credential from the request directly (a header or a query parameter). */
function readsCredential(expr: string, moduleText: string): boolean {
  for (const match of expr.matchAll(/headers\.get\(\s*([^()]+?)\s*\)/g))
    if (isCredentialHeader(match[1] ?? '', moduleText)) return true;
  return /searchParams\.get\(/.test(expr);
}

/** Credential reads in a function's text before `until`: the variables that hold them. */
function credentialVariables(
  raw: string,
  blanked: string,
  from: number,
  until: number,
  signature: string
): { names: Set<string>; kinds: Set<string>; first: number } {
  const names = new Set<string>();
  const kinds = new Set<string>();
  let first = -1;
  const source = raw.slice(from, until);
  const note = (kind: string, at: number): void => {
    kinds.add(kind);
    if (first < 0 || at < first) first = at;
  };
  const credentialHeader = (arg: string): boolean => isCredentialHeader(arg, raw);
  for (const match of source.matchAll(/headers\.get\(\s*([^()]+?)\s*\)/g)) {
    if (!credentialHeader(match[1] ?? '')) continue;
    note('header', from + match.index);
  }
  for (const match of source.matchAll(/searchParams\.get\(\s*['"`][A-Za-z0-9_-]+['"`]\s*\)/g))
    note('query', from + match.index);
  // Assignments: `const x = <expr>` and `let x = <expr>` up to the end of the statement.
  const assignments: { name: string; expr: string }[] = [];
  for (const match of blanked
    .slice(from, until)
    .matchAll(/\b(?:const|let|var)\s+([A-Za-z0-9_$]+)\s*(?::[^=]{0,120})?=\s*/g)) {
    const exprStart = from + match.index + match[0].length;
    const end = statementEnd(blanked, exprStart, until);
    assignments.push({ name: match[1] ?? '', expr: raw.slice(exprStart, end) });
  }
  const credentialExpr = (expr: string): boolean => {
    for (const match of expr.matchAll(/headers\.get\(\s*([^()]+?)\s*\)/g))
      if (credentialHeader(match[1] ?? '')) return true;
    if (/searchParams\.get\(/.test(expr)) return true;
    return [...names].some((name) =>
      new RegExp(`(?<![A-Za-z0-9_$])${escapeRegex(name)}(?![A-Za-z0-9_$])`).test(expr)
    );
  };
  // Body fields: a field of a value parsed from the request body (`body.x`, `payload['x']`).
  const bodies = new Set<string>();
  for (const assignment of assignments)
    if (/\b(?:req|request)\.(?:json|formData|text)\s*\(/.test(assignment.expr))
      bodies.add(assignment.name);
  // A parameter that holds the parsed body (`body: Record<string, unknown>`, or named body).
  for (const match of signature.matchAll(/\b(body|payload)\s*[:,)]/g))
    if (match[1] !== undefined) bodies.add(match[1]);
  for (let pass = 0; pass < 4; pass += 1) {
    for (const assignment of assignments) {
      if (names.has(assignment.name)) continue;
      const fromBody = [...bodies].some((body) =>
        new RegExp(`(?<![A-Za-z0-9_$])${escapeRegex(body)}\\s*(?:\\.\\s*[A-Za-z0-9_$]+|\\[)`).test(
          assignment.expr
        )
      );
      if (credentialExpr(assignment.expr) || fromBody) {
        names.add(assignment.name);
        if (fromBody) {
          const at = raw.indexOf(assignment.expr, from);
          note('body', at < 0 ? from : at);
        }
      }
    }
  }
  return { names, kinds, first };
}

/** The end of the statement that starts at `start`: a `;` or a newline at depth 0. */
function statementEnd(blanked: string, start: number, limit: number): number {
  let depth = 0;
  for (let k = start; k < limit; k += 1) {
    const c = blanked[k];
    if (c === '(' || c === '[' || c === '{') depth += 1;
    else if (c === ')' || c === ']' || c === '}') {
      depth -= 1;
      if (depth < 0) return k;
    } else if (depth === 0 && c === ';') return k;
    else if (depth === 0 && c === '\n') {
      const rest = blanked.slice(k + 1).trimStart();
      // A continued expression (`? a`, `|| b`, `.x()`) is the same statement.
      if (!/^(?:\?|:|\|\||&&|\.|\+|-|\?\?)/.test(rest)) return k;
    }
  }
  return limit;
}

/** Local functions whose body compares in constant time (digests and an XOR that accumulates). */
function constantTimeHelpers(
  modules: readonly Module[],
  blankedByModule: ReadonlyMap<Module, string>,
  rangesByModule: ReadonlyMap<Module, readonly FunctionRange[]>
): Set<string> {
  const names = new Set<string>();
  for (const module of modules) {
    const ranges = rangesByModule.get(module) ?? functionsOf(blankedByModule.get(module) ?? '');
    for (const range of ranges) {
      if (range.name === null) continue;
      const body = module.text.slice(range.bodyStart, range.end);
      if (/\|=\s*[^;\n]*\^/.test(body) || /timingSafeEqual\s*\(/.test(body)) names.add(range.name);
    }
  }
  return names;
}

interface Refusal {
  module: Module;
  index: number;
  how: string;
  weakAt: number | null;
}

/** Whether `name` is called (or passed on, as Deno.serve(handler) does) in `blanked` outside `skip`. */
function used(blanked: string, name: string, skip: FunctionRange | null): boolean {
  const re = new RegExp(`(?<![A-Za-z0-9_$])${escapeRegex(name)}(?![A-Za-z0-9_$])\\s*[(,)]`, 'g');
  for (const match of blanked.matchAll(re)) {
    if (skip !== null && match.index >= skip.start && match.index <= skip.bodyStart) continue;
    return true;
  }
  return false;
}

/** The refusals in `module` that a credential check decides, in order. */
function structuralRefusals(
  module: Module,
  blanked: string,
  ranges: readonly FunctionRange[],
  helpers: ReadonlySet<string>
): Refusal[] {
  const found: Refusal[] = [];
  for (const match of blanked.matchAll(REFUSAL)) {
    const fn = enclosing(ranges, match.index);
    if (fn === undefined) continue;
    const from = fn.bodyStart;
    const until = match.index;
    const credentials = credentialVariables(
      module.text,
      blanked,
      from,
      until,
      module.text.slice(fn.start, fn.bodyStart)
    );
    if (credentials.kinds.size === 0 && credentials.names.size === 0) continue;
    const before = module.text.slice(from, until);
    const blankBefore = blanked.slice(from, until);
    const mentions = (expr: string): boolean =>
      [...credentials.names].some((name) =>
        new RegExp(`(?<![A-Za-z0-9_$])${escapeRegex(name)}(?![A-Za-z0-9_$])`).test(expr)
      ) || readsCredential(expr, module.text);
    let decided: { how: string; at: number; weak: boolean } | null = null;
    // A constant-time helper given the credential.
    for (const helper of helpers) {
      for (const call of before.matchAll(
        new RegExp(`(?<![A-Za-z0-9_$])${escapeRegex(helper)}\\s*\\(`, 'g')
      )) {
        const end = statementEnd(blanked, from + call.index + call[0].length, until);
        if (mentions(module.text.slice(from + call.index, end)))
          decided ??= { how: 'compare', at: from + call.index, weak: false };
      }
    }
    // An inline loop accumulating XOR, after the credential is read.
    const xor = /\|=\s*[^;\n]*\^/.exec(blankBefore);
    if (xor !== null && credentials.first >= 0 && from + xor.index > credentials.first)
      decided ??= { how: 'compare', at: from + xor.index, weak: false };
    // A call the credential (or a value derived from it) is passed to, which can refuse it.
    for (const call of blankBefore.matchAll(/\.rpc\(|\bawait\s+[A-Za-z0-9_$.]+\s*\(/g)) {
      const at = from + call.index;
      const end = statementEnd(blanked, at + call[0].length, until);
      const text = module.text.slice(at, end);
      if (!mentions(text.slice(call[0].length))) continue;
      if (/crypto\.subtle\.digest|sha256|hash/i.test(text.slice(0, 60)) && !/\.rpc\(/.test(text))
        continue;
      decided ??= { how: 'consume', at, weak: false };
    }
    // ===, !==, == or != with a value that is not a literal.
    for (const compare of blankBefore.matchAll(
      /([A-Za-z0-9_$.?]+)\s*(!==|===|!=|==)\s*([A-Za-z0-9_$.?()]+)/g
    )) {
      const left = compare[1] ?? '';
      const right = compare[3] ?? '';
      const credentialSide = [left, right].find((side) =>
        [...credentials.names].some((name) => side === name || side.startsWith(`${name}.`))
      );
      if (credentialSide === undefined) continue;
      const other = credentialSide === left ? right : left;
      if (/^(null|undefined|true|false|\d+|typeof)$/.test(other) || other.startsWith("'")) continue;
      if (/\.length$/.test(credentialSide) || /\.length$/.test(other)) continue;
      decided ??= { how: 'compare', at: from + compare.index, weak: true };
      if (decided.how === 'compare' && decided.weak === false && decided.at > from + compare.index)
        decided = { how: 'compare', at: from + compare.index, weak: true };
    }
    if (decided === null) continue;
    // No service-role call that acts on the request before the answer (a rate limit or a log, and
    // the call that consumes the credential, may).
    const acting = [...blankBefore.matchAll(/\.(?:rpc|from)\(\s*['"`]?/g)].some((call) => {
      const at = from + call.index;
      const name =
        /\.(?:rpc|from)\(\s*['"`]([A-Za-z0-9_]+)/.exec(module.text.slice(at, at + 120))?.[1] ?? '';
      if (MAY_COME_FIRST.test(name)) return false;
      if (decided?.how === 'consume' && at === decided.at) return false;
      const end = statementEnd(blanked, at, until);
      if (mentions(module.text.slice(at, end))) return false;
      return true;
    });
    if (acting) continue;
    const kinds = [...credentials.kinds].sort().join('+') || 'derived';
    found.push({
      module,
      index: match.index,
      how: `${kinds} ${decided.how}${fn.name === null ? '' : ` in ${fn.name}`}`,
      weakAt: decided.weak ? decided.at : null,
    });
    // A refusal whose function is a named helper counts only where it is used.
    if (fn.name !== null) {
      const last = found.at(-1);
      if (last !== undefined) (last as Refusal & { helper?: string }).helper = fn.name;
    }
  }
  return found;
}

const TOKEN_READ = /\bheaders\.get\(\s*['"`]authorization['"`]\s*\)/i;

/** The names the entry imports from a module under functions/_shared, by local name. */
function sharedImports(
  entry: Module,
  modules: readonly Module[]
): Map<string, { module: Module; name: string }> {
  const found = new Map<string, { module: Module; name: string }>();
  for (const match of entry.text.matchAll(
    /\bimport\s+(?:type\s+)?\{([^}]*)\}\s*from\s*['"](\.{1,2}\/[^'"]+)['"]/g
  )) {
    const file = joinPath(entry.file, match[2] ?? '');
    if (file === undefined || !`/${file}`.includes('/functions/_shared/')) continue;
    const module = modules.find((candidate) => candidate.file === file);
    if (module === undefined) continue;
    for (const part of (match[1] ?? '').split(',')) {
      const named = /^\s*(?:type\s+)?([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?\s*$/.exec(
        part
      );
      if (named?.[1] === undefined || /^\s*type\s/.test(part)) continue;
      found.set(named[2] ?? named[1], { module, name: named[1] });
    }
  }
  return found;
}

/** Whether the function `name` of `module` reads the Authorization header itself. */
function readsToken(module: Module, name: string): boolean {
  const range = functionsOf(blankCode(module.text)).find((candidate) => candidate.name === name);
  return range !== undefined && TOKEN_READ.test(module.text.slice(range.bodyStart, range.end));
}

/** Whether a service-role call that acts on the request runs in `blanked` between the offsets. */
function actsBefore(module: Module, blanked: string, from: number, until: number): boolean {
  return [...blanked.slice(from, until).matchAll(/\.(?:rpc|from)\(\s*['"`]?/g)].some((call) => {
    const at = from + call.index;
    const name =
      /\.(?:rpc|from)\(\s*['"`]([A-Za-z0-9_]+)/.exec(module.text.slice(at, at + 120))?.[1] ?? '';
    return !MAY_COME_FIRST.test(name);
  });
}

/** Local alias names imported for exported identifiers across `modules`. */
function importAliases(modules: readonly Module[]): Map<string, Set<string>> {
  const aliases = new Map<string, Set<string>>();
  for (const module of modules) {
    for (const match of module.text.matchAll(
      /\bimport\s+(?:type\s+)?\{([^}]{0,1000})\}\s*from\s*['"]\.{1,2}\/[^'"]{1,500}['"]/g
    )) {
      for (const part of (match[1] ?? '').split(',')) {
        const named = /^\s*(?:type\s+)?([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?\s*$/.exec(
          part
        );
        if (named?.[1] === undefined || /^\s*type\s/.test(part)) continue;
        if (named[2] !== undefined && named[2] !== named[1]) {
          const set = aliases.get(named[1]) ?? new Set<string>();
          set.add(named[2]);
          aliases.set(named[1], set);
        }
      }
    }
  }
  return aliases;
}

/** Whether `name` (or an imported alias of it) is invoked in `blanked` outside `skip`. */
function usedWithAliases(
  blanked: string,
  name: string,
  skip: FunctionRange | null,
  aliases: ReadonlyMap<string, ReadonlySet<string>>
): boolean {
  if (used(blanked, name, skip)) return true;
  for (const alias of aliases.get(name) ?? []) {
    if (used(blanked, alias, skip)) return true;
  }
  return false;
}

/**
 * The set of imported function names reachable from `entry` (directly called in `entry`, or called
 * transitively by a reachable function in an imported module).
 */
function reachableImportedFunctions(
  entry: Module,
  modules: readonly Module[],
  blankedByModule: ReadonlyMap<Module, string>,
  rangesByModule: ReadonlyMap<Module, readonly FunctionRange[]>,
  aliases: ReadonlyMap<string, ReadonlySet<string>>
): Set<string> {
  const reachable = new Set<string>();
  const entryBlanked = blankedByModule.get(entry) ?? '';
  const importedFns: { module: Module; range: FunctionRange; body: string }[] = [];
  for (const module of modules) {
    if (module === entry) continue;
    const blanked = blankedByModule.get(module) ?? '';
    for (const range of rangesByModule.get(module) ?? []) {
      if (range.name === null) continue;
      importedFns.push({ module, range, body: blanked.slice(range.bodyStart, range.end) });
      if (usedWithAliases(entryBlanked, range.name, null, aliases)) reachable.add(range.name);
    }
  }
  // Propagate through helper-to-helper calls across imported modules (up to 4 hops).
  for (let pass = 0; pass < 4; pass += 1) {
    let added = false;
    for (const caller of importedFns) {
      if (caller.range.name === null || !reachable.has(caller.range.name)) continue;
      for (const target of importedFns) {
        if (target.range.name === null || reachable.has(target.range.name)) continue;
        if (usedWithAliases(caller.body, target.range.name, null, aliases)) {
          reachable.add(target.range.name);
          added = true;
        }
      }
    }
    if (!added) break;
  }
  return reachable;
}

/**
 * The first refusal in the entry file that the verified token guards (see the header): where, and
 * whether it came from the header read inline or from a _shared helper.
 */
function sessionRefusal(
  entry: Module,
  entryBlanked: string,
  entryRanges: readonly FunctionRange[],
  modules: readonly Module[]
): { how: string; index: number } | undefined {
  const blanked = entryBlanked;
  const ranges = entryRanges;
  const imports = sharedImports(entry, modules);
  for (const match of blanked.matchAll(REFUSAL)) {
    const fn = enclosing(ranges, match.index);
    if (fn === undefined) continue;
    // A named function counts only where it is used (Deno.serve(handler), a wrapper's call).
    if (fn.name !== null && !used(blanked, fn.name, fn)) continue;
    // The `if (...)` whose consequent returns this refusal.
    const before = blanked.slice(fn.bodyStart, match.index);
    const ifs = [...before.matchAll(/\bif\s*\(/g)];
    const last = ifs.at(-1);
    if (last === undefined) continue;
    const ifAt = last.index;
    const open = ifAt + last[0].length - 1;
    let depth = 0;
    let close = -1;
    for (let k = open; k < before.length; k += 1) {
      if (before[k] === '(') depth += 1;
      else if (before[k] === ')') {
        depth -= 1;
        if (depth === 0) {
          close = k;
          break;
        }
      }
    }
    if (close < 0 || !/^\s*\{?\s*return\b[^;]*$/.test(before.slice(close + 1))) continue;
    const condition = before.slice(open + 1, close).trim();
    const tested =
      /^!\s*([A-Za-z_$][\w$]*)$/.exec(condition)?.[1] ??
      /^([A-Za-z_$][\w$]*)\s*={2,3}\s*(?:null|undefined)$/.exec(condition)?.[1];
    if (tested === undefined) continue;
    // The tested value's assignment in this function, before the `if`.
    const ifIndex = fn.bodyStart + ifAt;
    const assignment = new RegExp(
      `\\b(?:const|let|var)\\s+${escapeRegex(tested)}\\s*(?::[^=]{0,120})?=\\s*`
    ).exec(blanked.slice(fn.bodyStart, ifIndex));
    if (assignment === null) continue;
    const exprStart = fn.bodyStart + assignment.index + assignment[0].length;
    const expr = entry.text.slice(exprStart, statementEnd(blanked, exprStart, ifIndex));
    let how: string | undefined;
    if (TOKEN_READ.test(expr)) how = 'session header';
    else {
      const call = /^(?:await\s+)?(?:[A-Za-z_$][\w$]*\.)?([A-Za-z_$][\w$]*)\s*\(/.exec(expr.trim());
      const imported = call?.[1] === undefined ? undefined : imports.get(call[1]);
      if (imported !== undefined && readsToken(imported.module, imported.name))
        how = `session helper ${call?.[1] ?? ''}`;
    }
    if (how === undefined) continue;
    if (actsBefore(entry, blanked, fn.bodyStart, ifIndex)) continue;
    return { how: `${how}${fn.name === null ? '' : ` in ${fn.name}`}`, index: match.index };
  }
  return undefined;
}

/**
 * Whether an edge function checks its caller, read from `modules`: the entry file first, then the
 * modules it imports by a relative path. `options.gatewayVerifiesJwt` lets the verified token count
 * (see the header); the verify_jwt check never passes it.
 */
export function callerCheck(modules: readonly Module[], options: CallerOptions = {}): CallerCheck {
  const none: CallerCheck = { checks: false, how: null, file: null, line: null, weakCompare: null };
  const entry = modules[0];
  if (entry === undefined) return none;
  const blankedByModule = new Map<Module, string>();
  const rangesByModule = new Map<Module, FunctionRange[]>();
  for (const module of modules) {
    const blanked = blankCode(module.text);
    blankedByModule.set(module, blanked);
    rangesByModule.set(module, functionsOf(blanked));
  }
  const entryBlanked = blankedByModule.get(entry) ?? '';
  const entryRanges = rangesByModule.get(entry) ?? [];
  const aliases = importAliases(modules);
  const reachable = reachableImportedFunctions(
    entry,
    modules,
    blankedByModule,
    rangesByModule,
    aliases
  );
  const markerMatchesIn = (module: Module, pattern: RegExp): number | undefined => {
    const blanked = blankedByModule.get(module) ?? '';
    const ranges = rangesByModule.get(module) ?? [];
    const globalRe = new RegExp(
      pattern.source,
      pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`
    );
    for (const match of blanked.matchAll(globalRe)) {
      if (module === entry) return match.index;
      const fn = enclosingNamed(ranges, match.index);
      if (fn === undefined || (fn.name !== null && reachable.has(fn.name))) return match.index;
    }
    return undefined;
  };
  for (const module of modules) {
    for (const marker of AUTH_MARKERS) {
      const index = markerMatchesIn(module, marker);
      if (index !== undefined)
        return {
          checks: true,
          how: 'marker',
          file: module.file,
          line: lineOf(module.text, index),
          weakCompare: null,
        };
    }
    const keyIndex = markerMatchesIn(module, API_KEY_MARKER);
    if (keyIndex !== undefined)
      return {
        checks: true,
        how: 'api_key',
        file: module.file,
        line: lineOf(module.text, keyIndex),
        weakCompare: null,
      };
  }
  const helpers = constantTimeHelpers(modules, blankedByModule, rangesByModule);
  for (const module of modules) {
    const blanked = blankedByModule.get(module) ?? '';
    const ranges = rangesByModule.get(module) ?? [];
    for (const refusal of structuralRefusals(module, blanked, ranges, helpers)) {
      const helper = (refusal as Refusal & { helper?: string }).helper;
      // A named function counts when it is used: reachable from the entry for an imported helper,
      // anywhere in its own module (other than its definition) for a local one.
      if (helper !== undefined) {
        const definition = ranges.find((range) => range.name === helper) ?? null;
        const inEntry =
          module === entry ? used(entryBlanked, helper, definition) : reachable.has(helper);
        if (!inEntry) continue;
      }
      return {
        checks: true,
        how: refusal.how,
        file: module.file,
        line: lineOf(module.text, refusal.index),
        weakCompare:
          refusal.weakAt === null
            ? null
            : { file: module.file, line: lineOf(module.text, refusal.weakAt) },
      };
    }
  }
  if (options.gatewayVerifiesJwt === true) {
    const session = sessionRefusal(entry, entryBlanked, entryRanges, modules);
    if (session !== undefined)
      return {
        checks: true,
        how: session.how,
        file: entry.file,
        line: lineOf(entry.text, session.index),
        weakCompare: null,
      };
  }
  return none;
}

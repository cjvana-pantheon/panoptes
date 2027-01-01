// The last step before any text leaves for a model provider. The provider builds its request only
// from what this module returns, so every message part is at least scrubbed for key-shaped strings.
//
// What each kind of part gets, precisely:
// - A part marked as text from outside the platform goes through the same case redaction that
//   guards local drafts, which keeps ordinary words and withholds credential clauses, opaque
//   values, structured fragments and anything over 20,000 characters. It is then scrubbed for
//   key shapes.
// - A part marked as source code (`kind: 'source'`) goes through `redactSourceForAudit`, which
//   preserves source readability while deterministically scrubbing secrets, JWTs, API keys,
//   hardcoded passwords, private key blocks, database URLs with credentials and webhook URLs.
// - A part passed as a plain string is treated as platform text and is scrubbed for key shapes
//   only. A caller that passes outside text as a plain string skips the case redaction. Nothing
//   here can detect that, so the marker is the caller's duty.
// - The JSON Schema of a structured request is platform text and is sent as written.
//
// Redaction can miss private details. It is a second line behind choosing what to send.
import {
  type ModelMessage,
  type ModelTextPart,
  redactBriefProse,
  redactCaseText,
} from '@panoptes/core';

const HIDDEN = '[redacted]';

const PEM_BLOCK_SHAPE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)/g;

// Applied in this order: the specific shapes, signed tokens, the general shapes, then long
// encoded runs. Each pattern is global, and each step is written to take time in proportion to
// the text: no shape lets many overlapping starts each scan a long run. The provider also
// refuses a request over its size limit before any of these runs. A test feeds each shape
// 200 kB built to slow it down.
const SPECIFIC_SHAPES: readonly RegExp[] = [
  PEM_BLOCK_SHAPE,
  /https:[/][/](?:[\w-]+[.])?discord(?:app)?[.]com[/]api[/](?:v\d+[/])?webhooks[/][^\s"'`<>]+/gi,
  /https:[/][/]hooks[.]slack[.]com[/](?:services|workflows)[/][^\s"'`<>]+/gi,
  /https:[/][/]hooks[.]zapier[.]com[/]hooks[/]catch[/][^\s"'`<>]+/gi,
  /https:[/][/](?:[\w-]+[.])?(?:webhook[.]office[.]com[/]webhookb2|outlook[.]office[.]com[/]webhook)[/][^\s"'`<>]+/gi,
  // The password of a URL with credentials (postgresql://, redis://:pass@host, https://, etc.).
  /(?<=:[/][/][^\s/:@"'`]{0,128}:)[^\s/@"'`]+(?=@)/g,
  /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}/gi,
  // Aligned with OPENROUTER_KEY_SHAPE (sk-or-v1-[!-~]{11,247}), stopping at whitespace/quotes/angles.
  /\bsk-or-v1-[A-Za-z0-9!#$%&()*+,./:;=?@[\\\]^_{|}~-]{8,}/g,
  /\bsk-[A-Za-z0-9_-]{16,}/g,
  /\bsb_secret_[A-Za-z0-9_-]{16,}/g,
  /\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{38,}/g,
  /\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{16,}/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /(?<![0-9A-Za-z_-])AIza[0-9A-Za-z_-]{30,60}(?![0-9A-Za-z_-])/g,
  /\bSG[.][A-Za-z0-9_-]{16,}[.][A-Za-z0-9_-]{16,}/g,
  /\b(?:glpat|pypi)-[A-Za-z0-9_-]{20,}/g,
  /\bnpm_[A-Za-z0-9]{20,}/g,
  /\bsq0(?:atp|csp)-[A-Za-z0-9_-]{20,}/g,
];

// A signed token (3-part JWS) or encrypted token (5-part JWE, including direct `eyJ..iv.ct.tag`),
// starting with `eyJ` at a word boundary. Each run of dotted segments is taken whole (allowing a
// single empty segment `..` for direct JWEs without eating trailing sentence punctuation) and
// scanned once left to right in linear time.
const SEGMENT_RUN = /[A-Za-z0-9_-]+(?:[.]{1,2}[A-Za-z0-9_-]+)*/g;

/** Where a token can start in a segment: the first `eyJ` at a word boundary with six characters after it. */
function tokenStart(segment: string): number {
  for (let at = segment.indexOf('eyJ'); at !== -1; at = segment.indexOf('eyJ', at + 1))
    if ((at === 0 || segment[at - 1] === '-') && segment.length - at >= 9) return at;
  return -1;
}

function hideSignedTokens(run: string, hide: () => string): string {
  if (!run.includes('eyJ')) return run;
  const segments = run.split('.');
  const kept: string[] = [];
  for (let index = 0; index < segments.length; index += 1) {
    const first = segments[index] ?? '';
    const second = segments[index + 1] ?? '';
    const third = segments[index + 2] ?? '';
    const fourth = segments[index + 3] ?? '';
    const fifth = segments[index + 4] ?? '';
    const at = index + 2 < segments.length ? tokenStart(first) : -1;
    // 5-part direct JWE (`eyJheader..iv.ciphertext.tag`) or key-wrapped JWE (`eyJ.ek.iv.ct.tag`).
    if (
      at !== -1 &&
      index + 4 < segments.length &&
      ((second === '' && third.length >= 6 && fourth.length >= 1 && fifth.length >= 6) ||
        (second.length >= 6 &&
          third.length >= 6 &&
          fourth.length >= 6 &&
          fifth.length >= 6 &&
          tokenStart(fourth) === -1))
    ) {
      kept.push(first.slice(0, at) + hide());
      index += 4;
    } else if (at !== -1 && second.length >= 6 && third.length >= 6) {
      kept.push(first.slice(0, at) + hide());
      index += 2;
    } else {
      kept.push(first);
    }
  }
  return kept.join('.');
}

const GENERAL_SHAPES: readonly RegExp[] = [
  /\bpanoptes_[A-Za-z0-9]{8}_[A-Za-z0-9]{32}/g,
  /\bpansl_[A-Za-z0-9]{32}/g,
  /\b(?:sk|pk|rk)_(?:test|live)_[A-Za-z0-9]{8,}/g,
  /\bwhsec_[A-Za-z0-9+/=_-]{12,}/g,
  /\b(?:sbp|phc|phx)_[A-Za-z0-9_-]{16,}/g,
  // Generated secrets and 0x-prefixed 64-hex private keys. Full commit and digest values share
  // that shape and are withheld with them.
  /\b(?:0[xX])?[0-9a-fA-F]{32,}\b/g,
];

// A long unbroken run (base64 or base64url) that mixes cases and digits, as an encoded secret does.
// The pattern takes each whole run in one step and the mix is tested on the run afterwards.
const ENCODED_RUN = /[A-Za-z0-9+/_-]{40,}={0,2}/g;
const mixed = (run: string) => /\d/.test(run) && /[a-z]/.test(run) && /[A-Z]/.test(run);

/** `text` with every key-shaped string replaced, and how many were replaced. */
export function scrubKeyShapes(text: string): { text: string; replaced: number } {
  let replaced = 0;
  const hide = () => {
    replaced += 1;
    return HIDDEN;
  };
  let scrubbed = text;
  for (const shape of SPECIFIC_SHAPES) scrubbed = scrubbed.replace(shape, hide);
  scrubbed = scrubbed.replace(SEGMENT_RUN, (run) => hideSignedTokens(run, hide));
  for (const shape of GENERAL_SHAPES) scrubbed = scrubbed.replace(shape, hide);
  scrubbed = scrubbed.replace(ENCODED_RUN, (run) => (mixed(run) ? hide() : run));
  return { text: scrubbed, replaced };
}

const SECRET_QUERY_PARAM =
  /([?&](?:token|key|api_key|apikey|secret|sig|signature|access_token|refresh_token|id_token|client_secret|authorization|auth|password|pwd|code|nonce|credential|credentials|session|session_id)=)([^\s&"'`<>]+)/gi;
const NON_SECRET_SUFFIX =
  /(?:^|[_.-])(?:label|hint|placeholder|message|msg|error|title|heading|description|field|type|kind|mode|format|param|query|route|path|file|dir|name|id|count|len|length|min|max|limit|ttl|expiry|expires|timeout|interval|budget|cost|status|state|source|present|enabled|required|valid|check|checked|masked|fingerprint|algo|algorithm|version|ref|arn|env|var|prompt|usage|reset)$/;
const SECRET_KEY_NAME =
  /(?:^|[_.-])(authorization|proxy_?authorization|cookie|set_?cookie|password|passwd|pwd|passphrase|secret|secret_?key|api_?key|access_?key|signing_?key|auth_?key|auth_?header|client_?key|admin_?key|webhook_?key|hmac_?key|session_?key|cookie_?key|csrf_?key|deploy_?key|ssh_?key|tls_?key|ssl_?key|storage_?key|stripe_?key|supabase_?key|openrouter_?key|openai_?key|anthropic_?key|gemini_?key|ollama_?key|llamacpp_?key|litellm_?key|access_?token|refresh_?token|auth_?token|bearer_?token|session_?token|private_?key|client_?secret|signing_?secret|webhook_?secret|jwt_?secret|service_?role_?key|db_?pass(?:word)?|encryption_?key|master_?key|anon_?key|database_?url|redis_?url|postgres(?:ql)?_?url|mongo(?:db)?_?uri|mysql_?url|dsn|connection_?string|conn_?str|credentials?|token)(?:[_.-][a-z0-9]+){0,3}$/;
const NON_SECRET_CONFIG_KEY =
  /^(?:public_|primary_key|foreign_key|asset_key|dedupe_key|ingest_key|event_key|sort_key|cache_key|locale_key|theme_key|partition_key|routing_key|idempotency_key|react_key|translation_key)/;
const SUFFIXED_CONFIG_SECRET_KEY =
  /(?:^|[_.-])(?:secret|token|password|passwd|pwd|passphrase|key)(?:[_.-][a-z0-9]+){0,2}$/;

function normalizeKeyIdent(ident: string): string {
  return ident.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
}

function isSecretKeyName(ident: string): boolean {
  const normalized = normalizeKeyIdent(ident);
  if (NON_SECRET_SUFFIX.test(normalized)) return false;
  return SECRET_KEY_NAME.test(normalized);
}

function isSecretConfigKeyName(ident: string): boolean {
  if (isSecretKeyName(ident)) return true;
  const normalized = normalizeKeyIdent(ident);
  if (NON_SECRET_SUFFIX.test(normalized) || NON_SECRET_CONFIG_KEY.test(normalized)) return false;
  return SUFFIXED_CONFIG_SECRET_KEY.test(normalized) && normalized !== 'key';
}

const TRAILING_IDENT = /([A-Za-z_][A-Za-z0-9_.-]{1,63})['"`]?$/;
const UNQUOTED_EQ_ASSIGN =
  /^((?:[0-9]+\t|[+-])?[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.-]{2,63})[ \t]*=[ \t]*)([^\s#'"`][^\r\n]*)/;
const UNQUOTED_YAML_ASSIGN =
  /^((?:[0-9]+\t|[+-])?[ \t]*(?:-[ \t]+)?([A-Za-z_][A-Za-z0-9_.-]{2,63})[ \t]*:[ \t]+)([^\s#'"`[{|>][^\r\n]*)/;
const YAML_BLOCK_SCALAR_START =
  /^(?:[0-9]+\t|[+-])?([ \t]*)(?:-[ \t]+)?([A-Za-z_][A-Za-z0-9_.-]{1,63})[ \t]*:[ \t]*[|>][+-]?[1-9]?[+-]?(?:[ \t]*(?:#.*)?)?$/;
const LINE_PREFIX = /^((?:[0-9]+\t|[+-])?)([ \t]*)(.*)$/;
const PLACEHOLDER_VALUE =
  /^(?:\[redacted\]|<[^<>]+>|\$\{\{[^}]+\}\}|\$\{[^}]+\}|\{\{(?:authorization|principal|role|tenant)\}\}|\$[A-Z_][A-Z0-9_]*|%(?:s|d)|string|number|boolean|object|function|symbol|bigint|undefined|null|true|false|required|optional|process\.env\.[A-Za-z0-9_]+|Deno\.env\.get\([^)]+\)|your[-_][A-Za-z0-9_-]+|example[-_]?[A-Za-z0-9_-]*|changeme|placeholder|x{6,}|0{6,})$/i;
const LIKELY_CODE_EXPR =
  /^(?:(?:await|new|typeof|function|async|readonly)\s+|(?:this|req|res|ctx|env|config|options|opts|props|state|self|process\.env|Deno\.env|import\.meta\.env|os\.environ)\b|[A-Za-z_$][A-Za-z0-9_$.]*\([^)]*\)[,;]?$|(?:string|number|boolean|unknown|any|never|void|null|undefined|Record|Promise|Array|Map|Set)(?:[\s|&<>[\],.?]+(?:string|number|boolean|unknown|any|never|void|null|undefined|Record|Promise|Array|Map|Set))*[,;]?$|[A-Za-z_$][A-Za-z0-9_$]*(?:\??\.[A-Za-z_$][A-Za-z0-9_$]*)*[,;]$)/;

const CREDENTIAL_AUTH_CLAUSE =
  /\b(Bearer|Basic)([ \t]+)([^\r\n"'`<>]+?)(?=["'`<>]|[.!?;,#]+(?:\s|$)|\r?\n|$|\s+to\s+(?:reproduce|verify|test)\b|\s+(?:and|then|but|so)\s+(?:then\s+)?(?:rotate|revoke|change|reset)\s+it\b|\s+(?:and|then|but|so)\s+it\s+(?:was\s+|were\s+)?(?:rotated|revoked|changed|reset)\b)/gi;
const CREDENTIAL_LABEL_CLAUSE =
  /(?<![?&])\b(password|passwd|passphrase|secret|token|credential|api[_ -]?key)(\s*[:=]\s*|\s+(?:is|was|equals)\s+)(?:"([^"\r\n]*)"|'([^'\r\n]*)'|`([^`\r\n]*)`|(?!Bearer(?:\s|$)|Basic(?:\s|$))([^\r\n"'`<>=]+?)(?=\s*=|[.!?;,#]+(?:\s|$)|\r?\n|$|\s+to\s+(?:reproduce|verify|test)\b|\s+(?:and|then|but|so)\s+(?:then\s+)?(?:rotate|revoke|change|reset)\s+it\b|\s+(?:and|then|but|so)\s+it\s+(?:was\s+|were\s+)?(?:rotated|revoked|changed|reset)\b))/gi;

function splitCredentialValue(raw: string): { value: string; suffix: string } {
  const trailingSpace = /[ \t]+$/.exec(raw)?.[0] ?? '';
  const core = raw.slice(0, raw.length - trailingSpace.length);
  const punctuation = /[.,!?;:]+$/.exec(core)?.[0] ?? '';
  return {
    value: core.slice(0, core.length - punctuation.length),
    suffix: punctuation + trailingSpace,
  };
}

function isUrlOrPathContext(text: string, offset: number): boolean {
  const lineStart =
    Math.max(text.lastIndexOf('\n', offset - 1), text.lastIndexOf('\r', offset - 1)) + 1;
  const prefix = text.slice(lineStart, offset);
  const token = prefix.split(/\s+/).at(-1) ?? '';
  const attached = prefix.length > 0 && !/\s$/.test(prefix);
  return (
    attached && (token.includes('://') || token.includes('/') || /(?:[?&][^=]*=)$/.test(token))
  );
}

function isSourceTypeAnnotation(
  text: string,
  offset: number,
  separator: string,
  matchEnd: number
): boolean {
  if (!separator.includes(':')) return false;
  const lineStart =
    Math.max(text.lastIndexOf('\n', offset - 1), text.lastIndexOf('\r', offset - 1)) + 1;
  const before = text.slice(lineStart, offset);
  if (
    !/\b(?:const|let|var|function|interface|type|class|enum|namespace|readonly|public|private|protected|static|export)\b/.test(
      before
    )
  )
    return false;
  return /^\s*(?:=|;|,|\)|\]|\}|$)/.test(text.slice(matchEnd));
}

function credentialNeedsRedaction(label: string, separator: string, value: string): boolean {
  const candidate = value.trim();
  if (
    candidate === '' ||
    isPlaceholderLiteral(candidate) ||
    LIKELY_CODE_EXPR.test(candidate) ||
    /^[a-z][a-z0-9+.-]*:\/\//i.test(candidate)
  )
    return false;
  const probe = `${label}${separator}${candidate}`.replace(/\bwas\b/i, 'is');
  const normalized = /^Basic\b/i.test(probe) ? probe.replace(/^Basic\b/i, 'Bearer') : probe;
  // Classify only the bounded clause; a whole-field prose pass would discard safe reproduction
  // URLs and source syntax.
  return redactBriefProse(normalized).includes(HIDDEN);
}

/** Redacts credential values in prose without discarding safe URLs or source syntax. */
export function redactCredentialClauses(text: string): string {
  const authRedacted = text.replace(
    CREDENTIAL_AUTH_CLAUSE,
    (match, scheme: string, space: string, raw: string, offset: number, whole: string) => {
      if (isUrlOrPathContext(whole, offset)) return match;
      const { value, suffix } = splitCredentialValue(raw);
      if (!credentialNeedsRedaction(scheme, space, value)) return match;
      return `${scheme}${space}${HIDDEN}${suffix}`;
    }
  );
  return authRedacted.replace(
    CREDENTIAL_LABEL_CLAUSE,
    (
      match,
      label: string,
      separator: string,
      doubleQuoted: string | undefined,
      singleQuoted: string | undefined,
      backtickQuoted: string | undefined,
      unquoted: string | undefined,
      offset: number,
      whole: string
    ) => {
      if (isUrlOrPathContext(whole, offset)) return match;
      const quote =
        doubleQuoted !== undefined
          ? '"'
          : singleQuoted !== undefined
            ? "'"
            : backtickQuoted !== undefined
              ? '`'
              : '';
      if (quote === '' && isSourceTypeAnnotation(whole, offset, separator, offset + match.length))
        return match;
      const raw = doubleQuoted ?? singleQuoted ?? backtickQuoted ?? unquoted ?? '';
      const { value, suffix } =
        quote === '' ? splitCredentialValue(raw) : { value: raw, suffix: '' };
      if (!credentialNeedsRedaction(label, separator, value)) return match;
      return `${label}${separator}${quote}${HIDDEN}${quote}${suffix}`;
    }
  );
}

function isPlaceholderLiteral(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed === '' || trimmed === HIDDEN) return true;
  if (PLACEHOLDER_VALUE.test(trimmed)) return true;
  return false;
}

function isAlreadyRedactedMultiline(body: string): boolean {
  const lines = body.split('\n');
  let sawContent = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed === '') continue;
    sawContent = true;
    if (trimmed !== HIDDEN) return false;
  }
  return sawContent;
}

function splitInlineComment(raw: string): { value: string; suffix: string } {
  const commentAt = raw.search(/[ \t]+#/);
  if (commentAt >= 0) {
    const body = raw.slice(0, commentAt);
    const trimmed = body.trimEnd();
    return { value: trimmed, suffix: raw.slice(trimmed.length) };
  }
  const trimmed = raw.trimEnd();
  return { value: trimmed, suffix: raw.slice(trimmed.length) };
}

function extractAssignedIdent(line: string, sepIdx: number, sep: ':' | '='): string | undefined {
  const start = Math.max(0, sepIdx - 160);
  const before = line.slice(start, sepIdx).trimEnd();
  const direct = TRAILING_IDENT.exec(before)?.[1];
  if (direct !== undefined && isSecretKeyName(direct)) return direct;
  if (sep !== '=') return undefined;
  // Support TypeScript type annotations before `=`, e.g.
  // `const password: string = "..."` or `readonly apiKey?: Record<string, string> = '...'`.
  // Scan backward from the end of `before` for a top-level `:` outside brackets/parens/generics.
  let depth = 0;
  let colonIdx = -1;
  for (let i = before.length - 1; i >= 0; i -= 1) {
    const ch = before[i];
    if (ch === '>' && i > 0 && before[i - 1] === '=') {
      i -= 1;
      continue;
    }
    if (ch === '>' || ch === ')' || ch === ']' || ch === '}') depth += 1;
    else if (ch === '<' || ch === '(' || ch === '[' || ch === '{') {
      if (depth === 0) break;
      depth -= 1;
    } else if (depth === 0) {
      if (ch === ';') break;
      if (ch === ':') {
        colonIdx = i;
        break;
      }
    }
  }
  if (colonIdx < 0) return undefined;
  const lhs = before
    .slice(0, colonIdx)
    .trimEnd()
    .replace(/[?!]+$/, '')
    .trimEnd();
  const typed = TRAILING_IDENT.exec(lhs)?.[1];
  return typed !== undefined && isSecretKeyName(typed) ? typed : undefined;
}

/**
 * Redacts multiline template literals (`` `...` ``) and triple-quoted literals (`"""..."""`,
 * `'''...'''`) assigned to secret key names in one linear pass while preserving exact line counts.
 */
function scrubMultilineLiterals(text: string, hide: () => string): string {
  if (!text.includes('`') && !text.includes('"""') && !text.includes("'''")) return text;
  let out = '';
  let lastEmit = 0;
  const len = text.length;
  const unclosed = new Set<string>();

  for (let i = 0; i < len; i += 1) {
    const sep = text[i];
    if (sep !== ':' && sep !== '=') continue;
    const prev = i > 0 ? text[i - 1] : '';
    const next = i + 1 < len ? text[i + 1] : '';
    if (
      sep === '=' &&
      (prev === '=' || prev === '!' || prev === '<' || prev === '>' || next === '>' || next === '=')
    )
      continue;
    if (sep === ':' && (prev === ':' || next === ':')) continue;

    let qIdx = i + 1;
    while (qIdx < len && (text[qIdx] === ' ' || text[qIdx] === '\t')) qIdx += 1;
    let delim: '"""' | "'''" | '`' | undefined;
    if (text.startsWith('"""', qIdx)) delim = '"""';
    else if (text.startsWith("'''", qIdx)) delim = "'''";
    else if (text[qIdx] === '`') delim = '`';
    if (delim === undefined || unclosed.has(delim)) continue;

    const lineStart = text.lastIndexOf('\n', i) + 1;
    const ident = extractAssignedIdent(text.slice(lineStart, i), i - lineStart, sep);
    if (ident === undefined) continue;

    const bodyStart = qIdx + delim.length;
    let closeIdx = -1;
    if (delim === '`') {
      for (let j = bodyStart; j < len; j += 1) {
        const ch = text[j];
        if (ch === '\\') {
          j += 1;
          continue;
        }
        if (ch === '`') {
          closeIdx = j;
          break;
        }
      }
    } else {
      for (let j = bodyStart; j < len; j += 1) {
        if (text[j] === '\\') {
          j += 1;
          continue;
        }
        if (text.startsWith(delim, j)) {
          closeIdx = j;
          break;
        }
      }
    }

    const bodyEnd = closeIdx < 0 ? len : closeIdx;
    const body = text.slice(bodyStart, bodyEnd);
    // Single-line backticks are handled by scrubQuotedAssignments; handle all triple-quoted and
    // any multiline (or unclosed) template literals here.
    const isMultiline = body.includes('\n');
    if (delim === '`' && !isMultiline && closeIdx >= 0) continue;
    if (closeIdx < 0) unclosed.add(delim);

    if (
      body.trim().length > 0 &&
      !isPlaceholderLiteral(body) &&
      !isAlreadyRedactedMultiline(body)
    ) {
      const replacement = isMultiline
        ? body
            .split('\n')
            .map((line) => (line.trim() === '' ? '' : hide()))
            .join('\n')
        : hide();
      out += text.slice(lastEmit, bodyStart) + replacement;
      if (closeIdx >= 0) {
        out += delim;
        lastEmit = closeIdx + delim.length;
        i = lastEmit - 1;
      } else {
        lastEmit = len;
        break;
      }
    } else if (closeIdx >= 0) {
      i = closeIdx + delim.length - 1;
    }
  }
  return lastEmit === 0 ? text : out + text.slice(lastEmit);
}

function findClosingQuote(line: string, qIdx: number, quote: string): number {
  const len = line.length;
  for (let j = qIdx + 1; j < len; j += 1) {
    const ch = line[j];
    if (ch === '\\') {
      j += 1;
      continue;
    }
    if (ch === quote) return j;
  }
  return -1;
}

function scrubQuotedAssignments(line: string, hide: () => string): string {
  let out = '';
  let lastEmit = 0;
  // Track quote chars that have no closing quote remaining on this line so unclosed quotes stay O(N).
  const unclosed = new Set<string>();
  const hasFallback = line.includes('||') || line.includes('??');
  const len = line.length;
  for (let i = 0; i < len; i += 1) {
    const sep = line[i];
    if (sep !== ':' && sep !== '=') continue;
    const prev = i > 0 ? line[i - 1] : '';
    const next = i + 1 < len ? line[i + 1] : '';
    let opStart = i;
    let opEnd = i + 1;
    let isComparison = false;
    if (sep === '=') {
      if (prev === '<' || prev === '>' || next === '>') continue;
      if (prev === '=') continue;
      if (prev === '!') {
        isComparison = true;
        opStart = i - 1;
        if (next === '=') opEnd = i + 2;
      } else if (next === '=') {
        isComparison = true;
        opEnd = line[i + 2] === '=' ? i + 3 : i + 2;
      }
    } else if (prev === ':' || next === ':') {
      continue;
    }

    let qIdx = opEnd;
    while (qIdx < len && (line[qIdx] === ' ' || line[qIdx] === '\t')) qIdx += 1;
    const quote = line[qIdx];

    // Support fallback expressions like `const apiKey = process.env.API_KEY || "secret"` or `?? "secret"`.
    if (
      hasFallback &&
      !isComparison &&
      sep === '=' &&
      quote !== '"' &&
      quote !== "'" &&
      quote !== '`'
    ) {
      const ident = extractAssignedIdent(line, opStart, '=');
      if (ident === undefined) continue;
      const limit = Math.min(len - 1, qIdx + 256);
      for (let k = qIdx; k < limit; k += 1) {
        const ch = line[k];
        if (ch === ';' || ch === '=') break;
        if ((ch === '|' && line[k + 1] === '|') || (ch === '?' && line[k + 1] === '?')) {
          let fq = k + 2;
          while (fq < len && (line[fq] === ' ' || line[fq] === '\t')) fq += 1;
          const fQuote = line[fq];
          if (fQuote !== '"' && fQuote !== "'" && fQuote !== '`') continue;
          if (unclosed.has(fQuote)) continue;
          const endIdx = findClosingQuote(line, fq, fQuote);
          const val = endIdx < 0 ? line.slice(fq + 1) : line.slice(fq + 1, endIdx);
          if (val.length > 0 && !isPlaceholderLiteral(val)) {
            if (endIdx < 0) {
              out += line.slice(lastEmit, fq + 1) + hide();
              lastEmit = len;
              i = len;
              break;
            }
            out += line.slice(lastEmit, fq + 1) + hide() + fQuote;
            lastEmit = endIdx + 1;
            i = endIdx;
            break;
          }
          if (endIdx < 0) unclosed.add(fQuote);
          else k = endIdx;
        }
      }
      continue;
    }

    if (quote !== '"' && quote !== "'" && quote !== '`') continue;
    if (unclosed.has(quote)) continue;

    const endIdx = findClosingQuote(line, qIdx, quote);
    if (endIdx < 0) {
      const val = line.slice(qIdx + 1);
      const ident = extractAssignedIdent(line, opStart, sep);
      if (ident !== undefined && val.length > 0 && !isPlaceholderLiteral(val)) {
        out += line.slice(lastEmit, qIdx + 1) + hide();
        lastEmit = len;
        break;
      }
      unclosed.add(quote);
      continue;
    }

    const val = line.slice(qIdx + 1, endIdx);
    if (val.length > 0 && !isPlaceholderLiteral(val)) {
      const ident = extractAssignedIdent(line, opStart, sep);
      if (ident !== undefined) {
        out += line.slice(lastEmit, qIdx + 1) + hide() + quote;
        lastEmit = endIdx + 1;
        i = endIdx;
      }
    }
  }
  return lastEmit === 0 ? line : out + line.slice(lastEmit);
}

function scrubLineAssignments(line: string, hide: () => string): string {
  if (!line.includes('=') && !line.includes(':')) return line;
  // Quoted assignments, comparisons and fallback literals.
  // Single linear pass per line matching each quote delimiter independently without length drop-off.
  let out = scrubQuotedAssignments(line, hide);
  // Unquoted `.env` / `.ini` assignments (case-insensitive, raw, numbered `<n>\t`, or diff `+/-`).
  const eqMatch = UNQUOTED_EQ_ASSIGN.exec(out);
  if (eqMatch?.[1] !== undefined && eqMatch[2] !== undefined && eqMatch[3] !== undefined) {
    const key = eqMatch[2];
    const { value: val, suffix } = splitInlineComment(eqMatch[3]);
    const isAllCaps = /^[A-Z][A-Z0-9_]{2,63}$/.test(key);
    const keyMatches = isAllCaps ? isSecretConfigKeyName(key) : isSecretKeyName(key);
    if (
      keyMatches &&
      val.length > 0 &&
      !isPlaceholderLiteral(val) &&
      (isAllCaps || !LIKELY_CODE_EXPR.test(val))
    ) {
      out = eqMatch[1] + hide() + suffix + out.slice(eqMatch[0].length);
    }
  }
  // Unquoted YAML `key: value` assignments (compose, K8s, Helm, workflows, config).
  const yamlMatch = UNQUOTED_YAML_ASSIGN.exec(out);
  if (yamlMatch?.[1] !== undefined && yamlMatch[2] !== undefined && yamlMatch[3] !== undefined) {
    const key = yamlMatch[2];
    const { value: val, suffix } = splitInlineComment(yamlMatch[3]);
    if (
      isSecretConfigKeyName(key) &&
      val.length > 0 &&
      !isPlaceholderLiteral(val) &&
      !LIKELY_CODE_EXPR.test(val)
    ) {
      out = yamlMatch[1] + hide() + suffix + out.slice(yamlMatch[0].length);
    }
  }
  return out;
}

/**
 * Source-aware redaction for deep audit packets. Preserves code syntax, line numbers and
 * structure (without case-redaction's 20,000-character truncation or code-stripping), while
 * deterministically scrubbing private keys, JWTs/JWEs, API keys, hardcoded passwords/secrets,
 * database URL credentials, webhook URLs, YAML/env assignments, multiline secret literals and
 * secret query parameters. Linear in input size.
 */
export function redactSourceForAudit(text: string): { text: string; replaced: number } {
  let replaced = 0;
  const hide = () => {
    replaced += 1;
    return HIDDEN;
  };
  // Redact multiline PEM blocks (including truncated PEMs ending at EOF and PGP private keys)
  // while preserving exact newline counts so numbered source packets never shift lines.
  let prepared = text.replace(PEM_BLOCK_SHAPE, (block) =>
    block
      .split('\n')
      .map(() => hide())
      .join('\n')
  );
  // Redact multiline template/triple-quoted secret assignments while preserving line counts.
  prepared = scrubMultilineLiterals(prepared, hide);
  const base = scrubKeyShapes(prepared);
  replaced += base.replaced;
  let scrubbed = base.text.replace(SECRET_QUERY_PARAM, (match, prefix: string, value: string) =>
    isPlaceholderLiteral(value) ? match : prefix + hide()
  );
  if (scrubbed.includes('=') || scrubbed.includes(':')) {
    let yamlBlockIndent: number | null = null;
    scrubbed = scrubbed
      .split('\n')
      .map((line) => {
        if (yamlBlockIndent !== null) {
          const parsed = LINE_PREFIX.exec(line);
          const prefix = parsed?.[1] ?? '';
          const indent = parsed?.[2] ?? '';
          const rest = parsed?.[3] ?? '';
          if (rest.trim() === '') return line;
          if (indent.length > yamlBlockIndent) {
            return rest.trim() === HIDDEN ? line : prefix + indent + hide();
          }
          yamlBlockIndent = null;
        }
        const blockStart = YAML_BLOCK_SCALAR_START.exec(line);
        if (
          blockStart?.[1] !== undefined &&
          blockStart[2] !== undefined &&
          isSecretConfigKeyName(blockStart[2])
        ) {
          yamlBlockIndent = blockStart[1].length;
          return line;
        }
        return scrubLineAssignments(line, hide);
      })
      .join('\n');
  }
  return { text: scrubbed, replaced };
}

function markers(text: string): number {
  return text.split(HIDDEN).length - 1;
}

function isSourcePart(part: ModelTextPart): part is Extract<ModelTextPart, { kind: 'source' }> {
  return typeof part !== 'string' && 'kind' in part && part.kind === 'source';
}

/** The size of the text a request carries before redaction, in UTF-16 units. */
export function messageTextSize(messages: readonly ModelMessage[]): number {
  let size = 0;
  for (const message of messages)
    for (const part of message.content)
      size += typeof part === 'string' ? part.length : part.text.length;
  return size;
}

export interface RedactedMessages {
  readonly messages: { role: ModelMessage['role']; content: string }[];
  /** Replacements made by redaction and key scrubbing together. */
  readonly redactions: number;
}

/** The messages as plain text for the wire. The parts of a message are joined by a line break. */
export function redactModelMessages(messages: readonly ModelMessage[]): RedactedMessages {
  let redactions = 0;
  const redacted = messages.map((message) => {
    const parts = message.content.map((part) => {
      if (isSourcePart(part)) {
        const scrubbed = redactSourceForAudit(part.text);
        redactions += scrubbed.replaced;
        return scrubbed.text;
      }
      const outside = typeof part !== 'string';
      const text = outside ? redactCaseText(part.text) : part;
      if (outside) redactions += markers(text);
      const scrubbed = scrubKeyShapes(text);
      redactions += scrubbed.replaced;
      return scrubbed.text;
    });
    return { role: message.role, content: parts.join('\n') };
  });
  return { messages: redacted, redactions };
}

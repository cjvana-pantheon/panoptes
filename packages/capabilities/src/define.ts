// What a capability is, who calls one, and the pagination shape every list capability shares.
//
// Every operation the platform offers is one capability, defined once here and in the files beside
// this one. The REST and MCP faces expose each capability as a route and a tool, so the checks that
// guard an operation (its scope, its input schema, its audit row) live in one place: `invoke`.

import type {
  AnalyticsSink,
  CapabilityEventName,
  Face,
  OwnProps,
  SharedProps,
} from '@panoptes/analytics';
import {
  IDENTIFIER_PATTERN,
  type Scope,
  type CiAccess,
  ciSource,
  scopeAllows,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';

/**
 * Who is calling a capability.
 *
 * An `account` is a signed-in person and a `token` an API token. Each carries the scopes it holds,
 * and `id` is the account's or the token's id. An account session takes its scopes from its role
 * through `scopesForRole`. A token also carries the id of the account that owns it and its
 * 8-character prefix, as they were when it authenticated: analytics attributes a token's calls to
 * its owner, and neither is ever used to decide what the token may do.
 *
 * `system` is the platform itself, and it passes every scope check. It is only ever constructed
 * in-process, by code that runs without a request (the admin script, the worker). Nothing may
 * build an Actor from request data except `authenticateToken`, which returns
 * `{ kind: 'token', id, scopes, ownerAccountId, prefix }` for a token it has checked.
 */
export type Actor =
  | { kind: 'account'; id: string; scopes: Scope[] }
  | {
      kind: 'token';
      id: string;
      scopes: Scope[];
      ownerAccountId: string;
      prefix: string;
      ci?: CiAccess;
      collector?: string;
      // Only the authenticated OTLP route sets this after normalizing the input.
      transport?: 'otlp';
    }
  | { kind: 'system' };

/** The message of the `forbidden` error for an actor without the scope a capability needs. */
export const SCOPE_REFUSAL_MESSAGE = 'this needs a scope you do not hold';

/** The message of the `invalid_input` error for input a capability's schema refuses. */
export const INPUT_REFUSAL_MESSAGE = 'the input does not match this capability';

/** Whether `actor` may use something that needs `needed`. */
export function actorAllows(actor: Actor, needed: Scope): boolean {
  return actor.kind === 'system' || scopeAllows(actor.scopes, needed);
}

// Keep operation discovery and invocation consistent for workspace-specific
// automation. Validate the source against the parsed operation input as well.
export function permitsOperation(
  actor: Actor,
  entry: Pick<Capability<unknown, unknown>, 'name' | 'scope'>
): boolean {
  if (!actorAllows(actor, entry.scope)) return false;
  if (actor.kind === 'token' && actor.collector)
    return !actor.ci && actor.transport === 'otlp' && entry.name === 'events.ingest';
  if (actor.kind !== 'token' || !actor.ci) return true;
  return actor.ci.purpose === 'report'
    ? entry.name === 'intake.preview' || entry.name === 'intake.apply'
    : entry.name === 'releases.evaluate';
}
export function permitsSource(actor: Actor, parsed: unknown): boolean {
  if (actor.kind !== 'token' || !actor.ci) return true;
  const source = ciSource.strip().safeParse(parsed);
  return (
    source.success &&
    source.data.repository === actor.ci.repository &&
    source.data.workspace === actor.ci.workspace &&
    source.data.branch === actor.ci.branch
  );
}

/** Process-local diagnostic hooks. */
export interface CallAnalytics {
  sink: AnalyticsSink;
  shared: SharedProps;
  face: Face;
}

/**
 * What a caller hands `invoke`: the database pool, who is calling and the clock, and optionally
 * the call's deadline signal, a shorter time bound and where its analytics events go.
 */
export interface Ctx {
  db: Sql;
  actor: Actor;
  now: () => Date;
  /**
   * Where the call's analytics events go. Without it the call sends none. invoke sends them only
   * after the call's transaction commits (see invokeWith).
   */
  analytics?: CallAnalytics;
  /**
   * Aborted on a REST disconnect or once a caller's deadline has passed. A call whose
   * signal is aborted before its transaction commits fails `internal` and commits nothing; see
   * invokeWith.
   */
  signal?: AbortSignal;
  /**
   * The server-side bound on each statement of the call's transaction, in milliseconds:
   * INVOKE_TIMEOUT_MS when absent. Only a test sets it, to a shorter bound; any value that is not a
   * whole number from 1 to INVOKE_TIMEOUT_MS fails the call `internal`.
   */
  timeoutMs?: number;
  /** Optional environment view for server-side file-path settings (defaults to process.env). */
  env?: Readonly<Record<string, string | undefined>>;
}

/**
 * Records an analytics event of the capability's own (only after commit). Never throws.
 * The event is held until the call's transaction commits and dropped if it does not, so a handler
 * tracks an event once the work it describes is done; its properties are ids, enums, numbers and
 * booleans the handler already has.
 */
export type Track = <N extends CapabilityEventName>(event: N, properties: OwnProps<N>) => void;

/**
 * What `invoke` hands a capability's handler. `db` is the transaction the call runs in: read-write
 * for a write capability, read-only for a read capability. The handler's work and, for a write,
 * its audit row commit together or not at all. `db.begin` inside a handler opens a savepoint.
 * `track` records an analytics event, sent only after the commit.
 */
export interface HandlerCtx {
  db: TransactionSql;
  actor: Actor;
  now: () => Date;
  track: Track;
  /** Present for callers with a signal. Check between reads without interrupting a running query. */
  assertActive?: () => void;
  /** Optional environment view for server-side file-path settings (defaults to process.env). */
  env?: Readonly<Record<string, string | undefined>>;
}

export interface Capability<I, O> {
  /** `area.verb`, lowercase; the MCP tool name replaces the dot with an underscore. */
  readonly name: string;
  /** A fixed string literal in source. It never holds stored or caller-supplied text. */
  readonly title: string;
  /** A fixed string literal in source. It never holds stored or caller-supplied text. */
  readonly description: string;
  readonly scope: Scope;
  /** A write is audited on success too (see `auditOk`), and runs in a read-write transaction. */
  readonly write: boolean;
  /** Keep every query of a multi-statement summary on one database snapshot. Reads only. */
  readonly repeatableRead?: true;
  readonly input: z.ZodType<I>;
  readonly output: z.ZodType<O>;
  /**
   * Whether the MCP face offers this capability as a tool; default true. False for a capability
   * whose output holds a plaintext secret (an API token, a sign-in token), which must never reach
   * an MCP transcript. REST still offers it.
   */
  readonly mcp?: boolean;
  /** A named web session is required, even for a token with all scopes. */
  readonly accountOnly?: boolean;
  /**
   * When a successful call of a write capability writes its `ok` audit row: `'always'` (the
   * default), `'never'`, or when this predicate returns true for the call's validated output. Where
   * the row is written, it commits with the call's work. A refusal, a failure or an error is
   * audited whatever this says, and a read's success is never audited. Only calls a worker makes
   * many times over (a heartbeat, a claim that finds nothing) should leave this; a test in
   * define.test.ts lists every capability that does.
   */
  readonly auditOk?: AuditOk<O>;
  /**
   * What the audit rows of a call keep of its input, for a capability whose caller could send
   * something Panoptes must not store. It gets the input as sent, refused or not. The result is
   * redacted and bounded like any other. Without it, the rows keep the whole input.
   */
  readonly auditInput?: (raw: unknown) => unknown;
  // A method signature on purpose: its parameter is checked bivariantly, so a Capability<I, O>
  // can sit in the registry as a Capability<unknown, unknown>. That is sound because invoke only
  // ever passes a handler the value its own `input` schema parsed.
  handler(ctx: HandlerCtx, input: I): Promise<O>;
}

/** When a successful write writes its `ok` audit row (see `Capability.auditOk`). */
export type AuditOk<O> = 'always' | 'never' | OutputPredicate<O>;

// A function type taken from a method, so its parameter is checked bivariantly, as `handler`'s is:
// a capability with a predicate over its own output can still sit in the registry as a
// Capability<unknown, unknown>. Sound for the same reason: invoke only passes the predicate the
// output that capability's own `output` schema parsed.
type OutputPredicate<O> = { check(output: O): boolean }['check'];

/** Whether a successful call of `capability` with this validated output writes its `ok` row. */
export function auditsSuccess(capability: Capability<unknown, unknown>, output: unknown): boolean {
  const rule = capability.auditOk ?? 'always';
  if (rule === 'always') return true;
  if (rule === 'never') return false;
  return rule(output);
}

/** Defines a capability. The result is frozen, so nothing can swap its handler or text later. */
export function defineCapability<I, O>(capability: Capability<I, O>): Capability<I, O> {
  return Object.freeze({ ...capability });
}

/** Whether the MCP face may offer `capability` as a tool (see `Capability.mcp`). */
export function exposedOverMcp(capability: Capability<unknown, unknown>): boolean {
  return capability.accountOnly !== true && capability.mcp !== false;
}

/**
 * The MCP tool name of `capability`: its name with the dot replaced by an underscore. A name is
 * `area.verb` with no underscore in the area, so the mapping is reversible; a test checks that it
 * is also free of collisions over the registry.
 */
export function mcpToolName(capability: Capability<unknown, unknown>): string {
  return capability.name.replace('.', '_');
}

const NUL = String.fromCharCode(0);

/**
 * Input text that a handler stores in a text column: `min` to `max` characters, with no U+0000
 * (PostgreSQL text cannot hold it) and no unpaired surrogate (it has no UTF-8 form, so it would be
 * stored as something other than what was sent). Either is `invalid_input`, not an internal error.
 */
export function storedTextSchema(min: number, max: number) {
  return z
    .string()
    .min(min)
    .max(max)
    .refine((text) => !text.includes(NUL) && text.isWellFormed(), {
      message: 'the text must not hold a NUL character or an unpaired surrogate',
    });
}

/** Input that a handler stores in or filters on an identifier column (IDENTIFIER_PATTERN). */
export const identifierSchema = z.string().regex(IDENTIFIER_PATTERN);

/** How deep a JSON object input may nest, counting the object itself as level 1. */
export const JSON_OBJECT_MAX_DEPTH = 32;
/** How long a JSON object input may be, as JSON.stringify writes it. */
export const JSON_OBJECT_MAX_CHARACTERS = 100_000;

function isStorableString(text: string): boolean {
  return !text.includes(NUL) && text.isWellFormed();
}

// Whether `value` is JSON that jsonb can store as it is, `level` levels down. Never throws for a
// value of any shape; a cycle runs into the depth bound.
function isStorableJson(value: unknown, level: number): boolean {
  switch (typeof value) {
    case 'boolean':
      return true;
    case 'number':
      return Number.isFinite(value);
    case 'string':
      return isStorableString(value);
    case 'object':
      break;
    default:
      return false;
  }
  if (value === null) return true;
  if (level > JSON_OBJECT_MAX_DEPTH) return false;
  if (Array.isArray(value)) {
    return value.every((item: unknown) => isStorableJson(item, level + 1));
  }
  const prototype: unknown = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) return false;
  return Object.entries(value).every(
    ([key, item]) => isStorableString(key) && isStorableJson(item, level + 1)
  );
}

/**
 * Input that a handler stores in a jsonb object column: a plain JSON object of at most 32 levels and
 * 100,000 characters, holding only null, booleans, finite numbers, strings, arrays and plain
 * objects, with no NUL character or unpaired surrogate in any string or key (jsonb refuses both).
 * Anything else is `invalid_input`, so no input can make the insert fail. A top-level `__proto__`
 * key is dropped by zod's record parsing, so it can never replace the object's prototype.
 */
export const jsonObjectSchema = jsonObjectUpTo(JSON_OBJECT_MAX_CHARACTERS);

/** `jsonObjectSchema` with another length limit. */
export function jsonObjectUpTo(maxCharacters: number) {
  return z
    .record(z.string(), z.unknown())
    .refine((value) => isStorableJson(value, 1) && JSON.stringify(value).length <= maxCharacters, {
      message:
        `the object must be plain JSON of at most 32 levels and ${maxCharacters} characters, ` +
        'with no NUL character or unpaired surrogate',
    });
}

// Pagination. Every list capability, in this package and later ones, takes
// `{ limit?: number, cursor?: string }` and returns `{ items, next_cursor: string | null }`.

export const PAGE_LIMIT_DEFAULT = 50;
export const PAGE_LIMIT_MAX = 200;

/** A page size: an integer of at least 1, default 50. A larger one is clamped to 200, not refused. */
export const pageLimitSchema = z
  .number()
  .min(1)
  .refine(Number.isInteger, 'the limit must be an integer')
  .transform((limit) => Math.min(limit, PAGE_LIMIT_MAX))
  .default(PAGE_LIMIT_DEFAULT);

const CURSOR_MAX_LENGTH = 512;

// Cursor parts. A cursor's parts end up as query parameters, so each part schema admits only values
// the database can read as its column's type: no cursor string of any content may make a list fail
// with `internal`. Every list builds its cursor from these.

const BIGINT_MAX = 9223372036854775807n;
const BIGINT_DIGITS = /^[1-9][0-9]{0,18}$/;

// zod runs a refinement even after an earlier check on the same string has failed, so each
// refinement below checks the format itself before it reads the value, and never throws.

/** A cursor part holding a positive bigint id (a bigserial), within PostgreSQL's bigint range. */
export const cursorBigintPart = z
  .string()
  .refine(
    (digits) => BIGINT_DIGITS.test(digits) && BigInt(digits) <= BIGINT_MAX,
    'the id is not a positive bigint'
  );

/**
 * The to_char format a list writes a timestamptz cursor part with, from `<column> at time zone
 * 'UTC'`: UTC to the microsecond, because a JavaScript Date keeps only milliseconds and two rows can
 * fall within one.
 */
export const CURSOR_TIME_FORMAT = 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"';

const CURSOR_TIME_PATTERN = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{6}Z$/;

/**
 * A cursor part holding a timestamptz as CURSOR_TIME_FORMAT writes it: a real calendar time in the
 * years 0001 to 9999. PostgreSQL has no year 0000, and the four-digit year keeps the top end within
 * what timestamptz holds.
 */
export const cursorTimePart = z.string().refine((time) => {
  if (!CURSOR_TIME_PATTERN.test(time) || Number(time.slice(0, 4)) < 1) return false;
  // A real calendar time: it reads back to the same text at millisecond precision.
  const millis = `${time.slice(0, 23)}Z`;
  const parsed = new Date(millis);
  return !Number.isNaN(parsed.getTime()) && parsed.toISOString() === millis;
}, 'the time is not one this list wrote');

/** A cursor part holding a uuid. */
export const cursorUuidPart = z.guid();

/** An opaque cursor: the base64url of a JSON array of strings. */
export function encodeCursor(parts: readonly string[]): string {
  return Buffer.from(JSON.stringify(parts), 'utf8').toString('base64url');
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((part: unknown) => typeof part === 'string');
}

function decodeCursor(cursor: string): string[] | undefined {
  let value: unknown;
  try {
    value = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
  } catch {
    return undefined;
  }
  // Only the exact text encodeCursor writes is accepted, so no other spelling of a cursor gets in.
  if (!isStringArray(value) || encodeCursor(value) !== cursor) return undefined;
  return value;
}

/**
 * A cursor field for an input schema: it decodes the cursor and checks its parts with `parts`. A
 * cursor this platform did not write, or one written by another list, fails validation, so the
 * caller gets `invalid_input` and no handler runs.
 */
export function cursorSchema<T>(parts: z.ZodType<T>): z.ZodType<T, string> {
  return z
    .string()
    .max(CURSOR_MAX_LENGTH)
    .transform((cursor, ctx) => {
      const decoded = decodeCursor(cursor);
      let parsed: z.ZodSafeParseResult<T> | undefined;
      try {
        parsed = decoded === undefined ? undefined : parts.safeParse(decoded);
      } catch {
        // A part schema that throws reads as a cursor this list did not write.
        parsed = undefined;
      }
      if (parsed === undefined || !parsed.success) {
        ctx.issues.push({
          code: 'custom',
          message: 'this is not a cursor from this list',
          input: cursor,
        });
        return z.NEVER;
      }
      return parsed.data;
    });
}

/** The output of a list capability whose items match `item`. */
export function pageSchema<T>(item: z.ZodType<T>) {
  return z.object({ items: z.array(item), next_cursor: z.string().nullable() });
}

/**
 * Builds a page from `rows`, fetched with `limit + 1` so that a row beyond the page shows there is a
 * next one. The cursor names the last row returned, through `cursorOf`.
 */
export function pageFrom<R, T>(
  rows: readonly R[],
  limit: number,
  toItem: (row: R) => T,
  cursorOf: (row: R) => readonly string[]
): { items: T[]; next_cursor: string | null } {
  const page = rows.slice(0, limit);
  const last = page.at(-1);
  return {
    items: page.map(toItem),
    next_cursor: rows.length > limit && last !== undefined ? encodeCursor(cursorOf(last)) : null,
  };
}

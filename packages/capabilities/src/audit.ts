// The audit log: how a call is written to it, how secrets are kept out of it, and audit.search.

import {
  AUDIT_OUTCOMES,
  type AuditOutcome,
  type ErrorCode,
  IDENTIFIER_PATTERN,
  auditEntryFromRow,
  auditEntrySchema,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import {
  type Actor,
  cursorBigintPart,
  cursorSchema,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
} from './define.js';

/** A JSON value, as the audit log's `args` column stores it. */
export type JsonValue =
  null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };

export const REDACTED = '[redacted]';

// A key whose value never reaches the audit log: one that, in lower case with every - and _
// removed, contains token, secret, password, passwd, apikey or authorization. That catches every
// spelling (signin_token, x-api-key, APIToken, JWTSecret, stripeApiKey) and also redacts some
// innocent keys (token_count); redacting more is the safe direction.
const SECRET_KEY_WORDS = [
  'webhook',
  'token',
  'secret',
  'password',
  'passwd',
  'apikey',
  'providerkey',
  'openrouterkey',
  'authorization',
];

function isSecretKey(key: string): boolean {
  const folded = key.toLowerCase().replaceAll('-', '').replaceAll('_', '');
  // Existing CI report uploads may include source text and other private fields.
  // Only the normalized receipt is retained. Keep report_id and other metadata visible.
  if (
    [
      'report',
      'q',
      'search',
      'question',
      'email',
      'displayname',
      'brief',
      'fingerprint',
      'pairingcode',
    ].includes(folded)
  )
    return true;
  return SECRET_KEY_WORDS.some((word) => folded.includes(word));
}

// An API token (TOKEN_FORMAT in tokens.ts), a sign-in token (SIGNIN_TOKEN_FORMAT in accounts.ts)
// or a supported LLM provider key anywhere in a string: a caller that puts its credential in the
// wrong field must not leave a live key in an append-only table. A test checks these against the formats.
const SECRET_TEXT =
  /panoptes_[A-Za-z0-9]{8}_[A-Za-z0-9]{32}|pansl_[A-Za-z0-9]{32}|sk-or-v1-[!-~]{11,247}|sk-ant-[A-Za-z0-9_-]{20,240}|sk-(?:proj-|svcacct-)[A-Za-z0-9_-]{20,240}|sk-[A-Za-z0-9_-]{32,240}|AIza[0-9A-Za-z_-]{30,60}/g;

// Bounds on what one audit row holds, so no input can make its audit insert fail by size: a string
// or key keeps its first 2000 characters, an array its first 100 items and an object its first 100
// keys, each with a marker saying how much was dropped. Deeper nesting than 32 levels is cut off;
// that also keeps a hostile input from overflowing the stack.
const MAX_TEXT = 2000;
const MAX_ITEMS = 100;
const MAX_KEYS = 100;
const MAX_DEPTH = 32;
// And on the whole row: args that serialise to more than this are replaced by a short summary.
const MAX_ARGS_CHARACTERS = 64_000;

/**
 * Audit args: `{ ...fields, input }`, where `input` is already redacted and `fields` holds only
 * short values (the auditText of an unknown capability name). When those args would serialise to
 * more than 64,000 characters, `input` becomes "[too large]" and `characters` records how many
 * there would have been, so no audit row is ever large and no insert can fail for size.
 */
export function auditArgs(
  input: JsonValue,
  fields: { [key: string]: JsonValue } = {}
): { [key: string]: JsonValue } {
  const args = { ...fields, input };
  const characters = JSON.stringify(args).length;
  if (characters <= MAX_ARGS_CHARACTERS) return args;
  return { ...fields, input: '[too large]', characters };
}

// jsonb refuses U+0000 and unpaired surrogates (JSON.stringify writes both as escapes, and the
// insert fails on them). Built from code points, so this file holds no escape sequence.
const NUL = String.fromCharCode(0);
const REPLACEMENT_CHARACTER = String.fromCodePoint(0xfffd);

/**
 * `text` with every U+0000 and every unpaired surrogate replaced by U+FFFD, so jsonb can store it.
 * Every string and key in audit args goes through this, a caller-supplied capability name included:
 * otherwise one such character in a refused call's input would make its audit row fail to insert.
 */
export function storableText(text: string): string {
  return text.toWellFormed().replaceAll(NUL, REPLACEMENT_CHARACTER);
}

/**
 * `text` as audit args hold it: every API token and sign-in token in it becomes "[redacted]", then
 * it is cut to 2000 characters with a "[N more characters dropped]" marker, then made storable by
 * storableText. Redacting first means a cut never leaves half of a token behind.
 */
export function auditText(text: string): string {
  const redacted = text
    .replace(SECRET_TEXT, REDACTED)
    .replace(
      /https:\/\/(?:[\w-]+\.)?discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks\/[^\s]+/gi,
      REDACTED
    )
    .replace(/https:\/\/hooks\.slack\.com\/services\/[^\s]+/gi, REDACTED);
  const bounded =
    redacted.length > MAX_TEXT
      ? `${redacted.slice(0, MAX_TEXT)}[${redacted.length - MAX_TEXT} more characters dropped]`
      : redacted;
  return storableText(bounded);
}

/**
 * A copy of `value` that the audit log can store. The value under any secret-bearing key, at any
 * depth in objects and arrays, becomes "[redacted]", and so does any API token or sign-in token
 * inside any string or key. It is also made into plain JSON the way JSON.stringify would, so the
 * insert cannot fail on it: undefined, functions and symbols are dropped from objects and become
 * null in arrays, a non-finite number and an invalid Date become null, a Date becomes its ISO string
 * and a bigint its decimal string, and every string and key goes through auditText. Arrays keep 100
 * items and objects 100 keys, with a marker for the rest. A repeated reference to an enclosing
 * object becomes "[cycle]", and anything nested deeper than 32 levels "[too deep]". Keys are copied
 * as data, so a "__proto__" key from JSON.parse stays a key and touches no prototype.
 */
export function redact(value: unknown): JsonValue {
  return copy(value, 0, new Set());
}

function copy(value: unknown, depth: number, enclosing: Set<object>): JsonValue {
  switch (typeof value) {
    case 'string':
      return auditText(value);
    case 'boolean':
      return value;
    case 'number':
      return Number.isFinite(value) ? value : null;
    case 'bigint':
      return value.toString();
    case 'undefined':
    case 'function':
    case 'symbol':
      return null;
    case 'object':
      break;
  }
  if (value === null) return null;
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value.toISOString();
  }
  if (depth >= MAX_DEPTH) return '[too deep]';
  if (enclosing.has(value)) return '[cycle]';
  enclosing.add(value);
  try {
    if (Array.isArray(value)) {
      const items = value
        .slice(0, MAX_ITEMS)
        .map((item: unknown): JsonValue => copy(item, depth + 1, enclosing));
      if (value.length > MAX_ITEMS) {
        items.push(`[${value.length - MAX_ITEMS} more items dropped]`);
      }
      return items;
    }
    const entries: [string, JsonValue][] = [];
    let droppedKeys = 0;
    for (const [key, item] of Object.entries(value)) {
      if (item === undefined || typeof item === 'function' || typeof item === 'symbol') continue;
      if (entries.length >= MAX_KEYS) {
        droppedKeys += 1;
        continue;
      }
      entries.push([
        auditText(key),
        isSecretKey(key) ? REDACTED : copy(item, depth + 1, enclosing),
      ]);
    }
    if (droppedKeys > 0) {
      entries.push(['[dropped]', `${droppedKeys} more keys dropped`]);
    }
    // fromEntries defines each key as an own property, "__proto__" included.
    return Object.fromEntries(entries);
  } finally {
    enclosing.delete(value);
  }
}

export interface AuditRecord {
  actor: Actor;
  /** A registered capability name, or `unknown` for a name that is not one. */
  capability: string;
  args: { [key: string]: JsonValue };
  outcome: AuditOutcome;
  errorCode: ErrorCode | null;
}

/** Inserts one audit row. `args` must already be redacted. */
export async function writeAudit(db: Sql | TransactionSql, record: AuditRecord): Promise<void> {
  const actorId = record.actor.kind === 'system' ? null : record.actor.id;
  await db`
    insert into audit_log (actor_kind, actor_id, capability, args, outcome, error_code)
    values (${record.actor.kind}, ${actorId}, ${record.capability}, ${db.json(record.args)},
            ${record.outcome}, ${record.errorCode})`;
}

// Authentication at the transport. The REST and MCP faces authenticate a request before any
// capability runs, so `invoke` never sees a failed authentication; these write its audit rows.
// The actor of a failure is the platform, because no caller was established. A presented
// credential never reaches a row: args hold only its kind, the client address and, for a refused
// signed assertion, a fixed reason code.

/** The kind of credential a request presented. */
export type CredentialKind = 'token' | 'session' | 'signin_link' | 'password' | 'passkey';

const PLATFORM: Actor = { kind: 'system' };

/**
 * Audits one failed authentication: `auth.failed`, actor `system`, outcome `denied`, error
 * `unauthenticated`, args `{ credential, address }`. A face that refused a signed assertion adds
 * `reason`: one fixed code from its own closed list, never a claim, a token or an error message.
 */
export async function auditFailedAuthentication(
  db: Sql,
  credential: CredentialKind,
  address: string,
  reason?: string
): Promise<void> {
  await writeAudit(db, {
    actor: PLATFORM,
    capability: 'auth.failed',
    args: {
      credential,
      address: auditText(address),
      ...(reason !== undefined && { reason: auditText(reason) }),
    },
    outcome: 'denied',
    errorCode: 'unauthenticated',
  });
}

/**
 * Audits that an address has failed authentication too often in the current window:
 * `auth.rate_limited`, actor `system`, outcome `denied`, error `rate_limited`, args `{ address }`.
 * The face writes one per address per window, in place of one row for each later failure.
 */
export async function auditAuthenticationLimited(db: Sql, address: string): Promise<void> {
  await writeAudit(db, {
    actor: PLATFORM,
    capability: 'auth.rate_limited',
    args: { address: auditText(address) },
    outcome: 'denied',
    errorCode: 'rate_limited',
  });
}

/**
 * Audits that an account signed in (a session was made from a sign-in link) or signed out (its
 * session was deleted): `auth.signin` or `auth.signout`, actor the account, outcome `ok`, args
 * `{ address }`. Pass the transaction that makes or deletes the session, so the row commits with it.
 */
export async function auditSessionEvent(
  db: Sql | TransactionSql,
  event: 'signin' | 'signout',
  accountId: string,
  address: string
): Promise<void> {
  await writeAudit(db, {
    // writeAudit records the kind and id; the scopes play no part in an audit row.
    actor: { kind: 'account', id: accountId, scopes: [] },
    capability: `auth.${event}`,
    args: { address: auditText(address) },
    outcome: 'ok',
    errorCode: null,
  });
}

// audit_log.id is a bigserial; its cursor is the id of the last entry returned.
const auditCursorSchema = cursorSchema(z.tuple([cursorBigintPart]));

export const auditSearch = defineCapability({
  name: 'audit.search',
  title: 'Search the audit log',
  description:
    'Lists audit log entries, newest first: every write made through the API or MCP, and every ' +
    'refused or failed call. Filters by capability name, outcome and actor id. Admin only.',
  scope: 'admin',
  write: false,
  input: z.strictObject({
    capability: z.string().regex(IDENTIFIER_PATTERN).optional(),
    outcome: z.enum(AUDIT_OUTCOMES).optional(),
    actor_id: z.guid().optional(),
    limit: pageLimitSchema,
    cursor: auditCursorSchema.optional(),
  }),
  output: pageSchema(auditEntrySchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select id, at, actor_kind, actor_id, capability, args, outcome, error_code, target_kind,
             target_id
      from audit_log
      where true
        ${input.capability === undefined ? db`` : db`and capability = ${input.capability}`}
        ${input.outcome === undefined ? db`` : db`and outcome = ${input.outcome}`}
        ${input.actor_id === undefined ? db`` : db`and actor_id = ${input.actor_id}`}
        ${input.cursor === undefined ? db`` : db`and id < ${input.cursor[0]}::bigint`}
      order by id desc
      limit ${input.limit + 1}`;
    const entries = rows.map(auditEntryFromRow);
    return pageFrom(
      entries,
      input.limit,
      (entry) => entry,
      (entry) => [entry.id]
    );
  },
});

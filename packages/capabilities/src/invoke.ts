// invoke: the one way a capability runs, and so the platform's main security boundary.

import { PanoptesError } from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { type JsonValue, auditArgs, auditText, redact, writeAudit } from './audit.js';
import { CallEvents, type InvokedCapability } from './call-events.js';
import {
  type Capability,
  type Ctx,
  type HandlerCtx,
  INPUT_REFUSAL_MESSAGE,
  SCOPE_REFUSAL_MESSAGE,
  type Track,
  permitsOperation,
  permitsSource,
  auditsSuccess,
} from './define.js';

/**
 * The capability name an audit row carries for a call whose name is not a registered capability.
 * Registered names always hold a dot, so it can never be one of them.
 */
export const UNKNOWN_CAPABILITY = 'unknown';

/**
 * The server-side bound, in milliseconds, on every statement a capability call runs in its
 * transaction, for every face. It is set with `set_config('statement_timeout', ..., true)` (SET
 * LOCAL) as the transaction's first statement, so it lapses with the transaction and needs no
 * privilege. Postgres cancels a statement that passes it, a lock wait included, with SQLSTATE
 * 57014 (`query_canceled`); the session is kept, the transaction rolls back and the pool connection
 * is returned. It is below the MCP face's 30-second request deadline.
 */
export const INVOKE_TIMEOUT_MS = 20_000;

// Only a signal check inside the transaction can produce this marker. A handler or
// audit error that coincides with a disconnect must still be reported as a failure.
class AbandonedCallError extends PanoptesError {
  constructor() {
    super('internal', 'the call was abandoned at its deadline');
  }
}

export function isAbandonedCall(error: unknown): boolean {
  return error instanceof AbandonedCallError;
}

/**
 * Runs the capability `name` from `registry` for `ctx.actor`:
 *
 * 1. A name that is not in the registry is `not_found`.
 * 2. An actor whose scopes do not allow the capability is `forbidden`, before its input is read.
 * 3. Input that fails the capability's input schema is `invalid_input`; no handler runs.
 * 4. The handler runs in a transaction: read-write for a write capability, read-only for a read
 *    one. Every statement in it is bounded by INVOKE_TIMEOUT_MS (or a test's shorter
 *    `ctx.timeoutMs`). Its output must pass the capability's output schema, or the call is
 *    `internal` and the output is never returned.
 * 5. A write's `ok` audit row is written in the same transaction as its work, so neither commits
 *    without the other. A write whose `auditOk` is `'never'`, or whose predicate is false for the
 *    validated output, writes no `ok` row; its refusals, failures and errors are audited all the
 *    same.
 * 6. A call whose `ctx.signal` is aborted when its transaction begins, or when its handler and its
 *    `ok` audit row are done, fails `internal` inside the transaction, so all it
 *    wrote rolls back, and it is audited as an error like any other failure. A handler can also
 *    call assertActive between queries to skip further work. The final check is the
 *    last step before the transaction commits; a signal that aborts after it, while the commit is on
 *    its way, does not stop the commit.
 *
 * Every refusal and every error is audited too (outcome `denied` for `forbidden` and
 * `unauthenticated`, else `error`), from outside the handler's transaction, so its rollback does not
 * take the audit row with it. If an audit row cannot be written, the call fails with `internal`. A
 * successful read is not audited. Audit args are `{ input }`, or what the capability's `auditInput`
 * keeps of it, with secrets redacted and sizes
 * bounded (a short summary when they would pass 64,000 characters), plus `name` for an unknown
 * capability. A thrown
 * error that is not an PanoptesError becomes `internal`, without its message; that includes one thrown
 * while the input is read or parsed, which is audited like any other failure.
 *
 * Analytics (`ctx.analytics`, see CallEvents): capability_invoked is sent exactly when the call
 * writes an audit row, once that row is written: after the commit for a success, after the failure
 * row for a failure. The events a handler tracks are sent only once its transaction has committed,
 * never for a call that rolled back. Nothing is sent from inside a transaction or an audit write, and
 * nothing the sink does changes the call's result.
 */
export async function invokeWith(
  registry: readonly Capability<unknown, unknown>[],
  ctx: Ctx,
  name: string,
  rawInput: unknown
): Promise<unknown> {
  const events = new CallEvents(ctx);
  const capability = registry.find((candidate) => candidate.name === name);
  const input = redactedInput(rawInput, capability?.auditInput);
  if (capability === undefined) {
    // The raw name is caller-supplied text; it goes inside args, where audit.search hands it back
    // as untrusted text, and never into the capability column with its format CHECK. It is bounded
    // and redacted like any string in args. Analytics names it `unknown` too.
    const unknownArgs = auditArgs(input, { name: auditText(name) });
    throw await refuse(ctx, events, UNKNOWN, unknownArgs, 'not_found', 'no such capability');
  }
  const args = auditArgs(input);
  const target: InvokedCapability = {
    name: capability.name,
    write: capability.write,
    scope: capability.scope,
  };

  // Only the in-process bootstrap may create the first administrator without a session.
  const bootstrap =
    ctx.actor.kind === 'system' &&
    ['accounts.create', 'accounts.create_signin_link'].includes(name);
  if (
    (capability.accountOnly && !bootstrap && ctx.actor.kind !== 'account') ||
    !permitsOperation(ctx.actor, capability)
  ) {
    throw await refuse(ctx, events, target, args, 'forbidden', SCOPE_REFUSAL_MESSAGE);
  }

  let parsed: ReturnType<typeof capability.input.safeParse>;
  try {
    parsed = capability.input.safeParse(rawInput);
  } catch (error) {
    // A schema that throws (a refinement with a bug, an input with a throwing getter) must still
    // end in an audited `internal`, never in an error that escapes invoke unrecorded.
    throw await recordFailure(ctx, events, target, args, internalError(error));
  }
  if (!parsed.success) {
    const error = new PanoptesError('invalid_input', INPUT_REFUSAL_MESSAGE, parsed.error.issues);
    throw await recordFailure(ctx, events, target, args, error);
  }

  if (!permitsSource(ctx.actor, parsed.data))
    throw await refuse(ctx, events, target, args, 'forbidden', SCOPE_REFUSAL_MESSAGE);
  let result: { output: unknown; audited: boolean };
  try {
    const timeoutMs = statementBound(ctx);
    // Choose isolation at BEGIN. The timeout query below already takes a snapshot.
    const readMode = capability.repeatableRead
      ? 'isolation level repeatable read read only'
      : 'read only';
    result = await ctx.db.begin(capability.write ? 'read write' : readMode, async (tx) => {
      // A call whose deadline passed while it waited for a connection runs nothing.
      assertNotAbandoned(ctx);
      // First, so every statement after it is bounded: the handler's and the ok audit row.
      await tx`select set_config('statement_timeout', ${String(timeoutMs)}, true)`;
      if (capability.write && ctx.actor.kind === 'token' && (ctx.actor.ci || ctx.actor.collector)) {
        // A credential can be revoked while a request waits for a connection.
        // Use the same lock order as a team access change.
        const actor = ctx.actor;
        const [owner] = await tx`select id from accounts where id=${actor.ownerAccountId}
          and role='admin' and disabled_at is null for share`;
        const [grant] = await tx`select id from api_tokens where id=${actor.id}
          and owner_account_id=${actor.ownerAccountId} and revoked_at is null
          and expires_at>${ctx.now()} and ci is not distinct from ${actor.ci ? tx.json(actor.ci) : null}::jsonb
          and collector is not distinct from ${actor.collector ?? null}::text for share`;
        if (!owner || !grant) throw new PanoptesError('forbidden', SCOPE_REFUSAL_MESSAGE);
      }
      const output = await run(capability, handlerCtx(ctx, tx, events.track), parsed.data);
      // A predicate that throws ends here like a handler that throws: rolled back, internal.
      const audited = capability.write && auditsSuccess(capability, output);
      if (audited) {
        await writeAudit(tx, {
          actor: ctx.actor,
          capability: capability.name,
          args,
          outcome: 'ok',
          errorCode: null,
        });
      }
      // The last check before postgres.js sends COMMIT: nothing is awaited between it and the
      // return, so a deadline that passed while the handler or the audit row ran rolls all of it
      // back.
      assertNotAbandoned(ctx);
      // Wrapped so that sql.begin never mistakes an array output for queries to pipeline. The audit
      // decision is carried out, so analytics follows the one already made, not a second one.
      return { output, audited };
    });
  } catch (error) {
    throw await recordFailure(ctx, events, target, args, asPanoptesError(error));
  }
  // Committed. Outside the catch above: whatever the sink does, a committed call is never reported
  // as a failure.
  events.committed(target, result.audited);
  return result.output;
}

/** What capability_invoked names for a call whose name is not a registered capability. */
const UNKNOWN: InvokedCapability = { name: UNKNOWN_CAPABILITY, write: null, scope: null };

/** The input as audit args hold it, or a marker when reading it throws (a throwing getter). */
function redactedInput(rawInput: unknown, keep = (raw: unknown) => raw): JsonValue {
  try {
    return redact(keep(rawInput));
  } catch {
    return '[unreadable input]';
  }
}

/**
 * The statement bound for the call: INVOKE_TIMEOUT_MS, or a test's shorter `ctx.timeoutMs`. Any
 * other value is refused, because 0 would switch the bound off.
 */
function statementBound(ctx: Ctx): number {
  const timeoutMs = ctx.timeoutMs ?? INVOKE_TIMEOUT_MS;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > INVOKE_TIMEOUT_MS) {
    throw internalError(
      new RangeError('a time bound must be a whole number of milliseconds from 1 to the default')
    );
  }
  return timeoutMs;
}

/** Throws the abandoned `internal` error when the call's deadline signal has aborted. */
function assertNotAbandoned(ctx: Ctx): void {
  if (ctx.signal?.aborted === true) {
    throw new AbandonedCallError();
  }
}

function handlerCtx(ctx: Ctx, tx: TransactionSql, track: Track): HandlerCtx {
  return {
    db: tx,
    actor: ctx.actor,
    now: ctx.now,
    track,
    ...(ctx.signal && { assertActive: () => assertNotAbandoned(ctx) }),
    ...(ctx.env && { env: ctx.env }),
  };
}

async function run(
  capability: Capability<unknown, unknown>,
  ctx: HandlerCtx,
  input: unknown
): Promise<unknown> {
  const output = capability.output.safeParse(await capability.handler(ctx, input));
  if (!output.success) {
    throw internalError(output.error);
  }
  return output.data;
}

/** Audits a refusal made before any handler runs, and returns the error to throw. */
function refuse(
  ctx: Ctx,
  events: CallEvents,
  capability: InvokedCapability,
  args: { [key: string]: JsonValue },
  code: 'not_found' | 'forbidden',
  message: string
): Promise<PanoptesError> {
  return recordFailure(ctx, events, capability, args, new PanoptesError(code, message));
}

/**
 * Writes the audit row for a failed call and returns the error the call fails with: `error`
 * itself, or `internal` when the audit row could not be written. Sends capability_invoked only
 * once the row is written, so an unwritten row sends nothing.
 */
async function recordFailure(
  ctx: Ctx,
  events: CallEvents,
  capability: InvokedCapability,
  args: { [key: string]: JsonValue },
  error: PanoptesError
): Promise<PanoptesError> {
  try {
    await writeAudit(ctx.db, {
      actor: ctx.actor,
      capability: capability.name,
      args,
      outcome: error.code === 'forbidden' || error.code === 'unauthenticated' ? 'denied' : 'error',
      errorCode: error.code,
    });
  } catch (auditError) {
    events.dropped();
    return internalError(auditError);
  }
  events.failed(capability, error.code);
  return error;
}

function asPanoptesError(error: unknown): PanoptesError {
  return error instanceof PanoptesError ? error : internalError(error);
}

/**
 * An `internal` error that says nothing about its cause. The cause is kept for server logs as a
 * non-enumerable property, like the one `new Error(message, { cause })` makes, so JSON.stringify or
 * a spread of the error never carries it: a database error's `detail` can hold row values.
 */
function internalError(cause: unknown): PanoptesError {
  const error = new PanoptesError('internal', 'internal error');
  Object.defineProperty(error, 'cause', {
    value: cause,
    enumerable: false,
    writable: true,
    configurable: true,
  });
  return error;
}

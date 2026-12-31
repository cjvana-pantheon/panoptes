import type { Capability } from '@panoptes/capabilities';
import { PanoptesError, type ErrorCode } from '@panoptes/core';
import type { Context } from 'hono';
import { z } from 'zod';

const messages: Record<ErrorCode, string> = {
  unauthenticated: 'Sign in to continue.',
  forbidden: 'You do not have permission to do this.',
  invalid_input: 'Check the supplied fields.',
  not_found: 'The requested record was not found.',
  conflict: 'The record changed. Refresh and try again.',
  rate_limited: 'Please wait before trying again.',
  internal: 'The request could not be completed.',
};

/**
 * An error whose message was written in this service for the caller to read. publicError returns the
 * message as it is, so build it only from fixed text or from facts in a capability's own schema.
 * Never put a submitted value, header, name or validator message in it.
 */
export class PublicError extends PanoptesError {
  constructor(code: ErrorCode, message: string) {
    super(code, message);
  }
}

/** A refusal by a limiter whose fixed window ends at `end`. Both times are in milliseconds. */
export class RateLimitedError extends PanoptesError {
  readonly retryAfterSeconds: number;
  constructor(end: number, now: number) {
    super('rate_limited', 'Please wait.');
    this.retryAfterSeconds = Math.max(1, Math.ceil((end - now) / 1000));
  }
}

// Use fixed error text for both transports. Validator messages can echo submitted content.
export function publicError(error: unknown) {
  const code = error instanceof PanoptesError ? error.code : 'internal';
  return { code, message: error instanceof PublicError ? error.message : messages[code] };
}

const schemas = new WeakMap<Capability<unknown, unknown>, z.core.JSONSchema.BaseSchema>();
export function inputJsonSchema(entry: Capability<unknown, unknown>) {
  const existing = schemas.get(entry);
  if (existing) return existing;
  const value = z.toJSONSchema(entry.input, { io: 'input' });
  schemas.set(entry, value);
  return value;
}

export function requireJson(c: Context) {
  if (c.req.header('content-type')?.split(';')[0]?.trim().toLowerCase() !== 'application/json')
    throw new PublicError('invalid_input', 'A JSON body is required.');
}

export class BodyLimit extends Error {}
// Enforce the bound on actual bytes as well as any declared size.
export async function boundedBody(c: Context, limit: number): Promise<Buffer> {
  if (Number(c.req.header('content-length') ?? '0') > limit) throw new BodyLimit();
  const body = c.req.raw.body;
  if (!body) throw new PanoptesError('invalid_input', 'Missing request body.');
  const reader: ReadableStreamDefaultReader<unknown> = body.getReader();
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!(value instanceof Uint8Array) || (bytes += value.byteLength) > limit) {
        // Release the reader without destroying the response socket. The
        // server adapter drains the remainder with its own size and time caps.
        throw new BodyLimit();
      }
      chunks.push(value);
    }
    return Buffer.concat(chunks, bytes);
  } finally {
    reader.releaseLock();
  }
}

// Every capability expects an object. A single MCP request cannot contain a batch of operations.
export async function jsonObject(c: Context, limit = 1_048_576): Promise<Record<string, unknown>> {
  const fail = () => new PublicError('invalid_input', 'Expected a bounded JSON object.');
  try {
    const decoded = new TextDecoder('utf-8', { fatal: true }).decode(await boundedBody(c, limit));
    const parsed: unknown = JSON.parse(decoded);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw fail();
    return parsed as Record<string, unknown>;
  } catch {
    throw fail();
  }
}

// A local OTLP/HTTP JSON adapter for structured application activity.
// Unknown fields (including bodies and trace metadata) never enter an
// invocation, error, log or audit entry. Grants are bound to one service.
import { createHash } from 'node:crypto';
import { promisify } from 'node:util';
import { gunzip } from 'node:zlib';
import { z } from 'zod';
import type { Context } from 'hono';
import { INGEST_BATCH_MAX, invoke } from '@panoptes/capabilities';
import {
  EVENT_ACTIONS,
  EVENT_ACTOR_KINDS,
  EVENT_OUTCOMES,
  PanoptesError,
  telemetrySource,
  type EventInput,
} from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import type { Access } from './auth.js';
import { boundedBody, BodyLimit, publicError, RateLimitedError } from './request.js';

const maxBytes = 1_048_576;
const unzip = promisify(gunzip);
const groups = z.object({
  resourceLogs: z
    .array(
      z.object({
        resource: z.object({ attributes: z.unknown() }).optional(),
        scopeLogs: z.array(z.object({ logRecords: z.array(z.unknown()).default([]) })).default([]),
      })
    )
    .default([]),
});
const log = z.object({
  attributes: z.unknown(),
  eventName: z.string().max(100).optional(),
  timeUnixNano: z.unknown().optional(),
  observedTimeUnixNano: z.unknown().optional(),
});
const attributes = z
  .array(z.object({ key: z.string().min(1).max(256), value: z.unknown() }))
  .max(128);
const text = z.object({
  stringValue: z
    .string()
    .min(1)
    .max(256)
    .refine((s) => s.trim() === s),
});
function values(raw: unknown, keys: readonly string[]) {
  const parsed = attributes.safeParse(raw);
  if (!parsed.success) return;
  const out = new Map<string, string>();
  for (const { key, value } of parsed.data) {
    if (!keys.includes(key)) continue;
    const item = text.safeParse(value);
    if (!item.success || out.has(key) || !item.data.stringValue.isWellFormed()) return;
    out.set(key, item.data.stringValue);
  }
  return out;
}
function instant(raw: unknown) {
  let ns: bigint;
  if (typeof raw === 'string' && /^[0-9]{1,20}$/.test(raw)) ns = BigInt(raw);
  else if (typeof raw === 'number' && Number.isInteger(raw) && raw > 0) ns = BigInt(raw);
  else return;
  if (ns <= 0n || ns > 18446744073709551615n) return;
  return new Date(Number(ns / 1_000_000n)).toISOString();
}
const action = z.enum(EVENT_ACTIONS).exclude(['risk_score_crossed']);
const category = z.enum(EVENT_ACTOR_KINDS);
const outcome = z.enum(EVENT_OUTCOMES);
function project(raw: unknown, source: string): EventInput | undefined {
  const parsed = log.safeParse(raw);
  if (!parsed.success) return;
  const record = parsed.data;
  const fields = values(record.attributes, [
    'log.record.uid',
    'activity.action',
    'activity.actor.kind',
    'activity.outcome',
  ]);
  const uid = fields?.get('log.record.uid');
  if (!fields || !uid) return;
  const named = fields.get('activity.action');
  if (named && record.eventName && named !== record.eventName) return;
  const type = action.safeParse(named || record.eventName);
  const actor = category.safeParse(fields.get('activity.actor.kind'));
  const result = outcome.safeParse(fields.get('activity.outcome'));
  const time = record.timeUnixNano;
  const at = instant(
    time === undefined || time === '0' || time === 0 ? record.observedTimeUnixNano : time
  );
  if (!at || !type.success || !actor.success || !result.success) return;
  // Preserve idempotency on retries without storing caller identifiers.
  const event_id = createHash('sha256').update(uid).digest('hex');
  return {
    source,
    event_id,
    at,
    action: type.data,
    actor: { kind: actor.data },
    outcome: result.data,
  };
}

async function decode(c: Context, gzip: boolean): Promise<unknown> {
  try {
    const body = await boundedBody(c, maxBytes);
    const bytes = gzip ? await unzip(body, { maxOutputLength: maxBytes }) : body;
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as unknown;
  } catch (error) {
    if (
      error instanceof BodyLimit ||
      (error instanceof Error && 'code' in error && error.code === 'ERR_BUFFER_TOO_LARGE')
    )
      throw new BodyLimit();
    throw new PanoptesError('invalid_input', 'Invalid OTLP data.');
  }
}
export async function receiveLogs(c: Context, access: Access, db: Sql, now: () => Date) {
  try {
    const actor = await access.actor(c, true);
    if (actor.kind !== 'token' || !actor.collector || actor.ci)
      throw new PanoptesError('forbidden', 'A collector grant is required.');
    const mime = c.req.header('content-type')?.split(';')[0]?.trim().toLowerCase();
    const coding = c.req.header('content-encoding')?.toLowerCase() ?? 'identity';
    if (mime !== 'application/json' || !['gzip', 'identity'].includes(coding))
      return c.json({ message: 'Send OTLP/HTTP JSON with gzip or no compression.' }, 415);
    const payload = groups.safeParse(await decode(c, coding === 'gzip'));
    if (!payload.success) return c.json({ message: 'Invalid OTLP log envelope.' }, 400);
    const events: EventInput[] = [];
    let received = 0;
    for (const resource of payload.data.resourceLogs) {
      const name = values(resource.resource?.attributes, ['service.name'])?.get('service.name');
      if (!name || name !== actor.collector)
        return c.json({ message: 'Every resource must match the service on the token.' }, 403);
      for (const scope of resource.scopeLogs) {
        received += scope.logRecords.length;
        if (received > INGEST_BATCH_MAX) throw new BodyLimit();
        for (const record of scope.logRecords) {
          const event = project(record, telemetrySource(actor.collector));
          if (event) events.push(event);
        }
      }
    }
    if (received === 0) return c.json({});
    const invalid =
      'Check the event timestamp, log.record.uid, action, actor category and outcome.';
    if (!events.length) return c.json({ message: invalid }, 400);
    await invoke(
      { db, actor: { ...actor, transport: 'otlp' }, now, signal: c.req.raw.signal },
      'events.ingest',
      { events }
    );
    if (events.length === received) return c.json({});
    return c.json({
      partialSuccess: {
        rejectedLogRecords: String(received - events.length),
        errorMessage: invalid,
      },
    });
  } catch (error) {
    if (error instanceof BodyLimit)
      return c.json(
        { message: 'Limit batches to 1 MiB before and after decoding and 1,000 records.' },
        413
      );
    const { code, message } = publicError(error);
    if (code === 'unauthenticated') {
      c.header('www-authenticate', 'Bearer');
      return c.json({ message }, 401);
    }
    if (code === 'forbidden') return c.json({ message }, 403);
    if (code === 'invalid_input') return c.json({ message }, 400);
    c.header(
      'retry-after',
      error instanceof RateLimitedError ? String(error.retryAfterSeconds) : '5'
    );
    return c.json({ message }, code === 'rate_limited' ? 429 : 503);
  }
}

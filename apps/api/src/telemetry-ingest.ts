// Streaming HTTP intake endpoints for high-volume SIEM logs (/v1/siem/ingest),
// eBPF kernel EDR telemetry (/v1/edr/ingest), and EDR sensor heartbeats (/v1/edr/heartbeat).
// Mirrors apps/api/src/otlp.ts security guarantees: service-only Bearer authentication,
// per-token bounded LRU token-bucket rate limiting (HTTP 429 + Retry-After),
// strict Content-Type and Content-Encoding validation (gzip, native zstd, identity; no stacked encodings),
// bounded streaming body reads and decompression (HTTP 413 on decompression bombs),
// structured batch observability receipts, and transactional DB writes with audit logging.

import * as zlib from 'node:zlib';
import type { Context } from 'hono';
import {
  EDR_INGEST_BATCH_MAX,
  INVOKE_TIMEOUT_MS,
  SIEM_INGEST_BATCH_MAX,
  auditArgs,
  edrHeartbeatInputSchema,
  ingestEdrEvents,
  ingestSiemRecords,
  permitsTelemetryIngestActor,
  recordEdrHeartbeat,
  redact,
  writeAudit,
  type Actor,
  type TelemetryIngestCapabilityName,
} from '@panoptes/capabilities';
import {
  EDR_PRODUCERS,
  PanoptesError,
  SIEM_PARSER_FORMATS,
  type EdrProducer,
  type ErrorCode,
  type SiemParserFormat,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import type { Access } from './auth.js';
import { BodyLimit, RateLimitedError, boundedBody, publicError } from './request.js';

export const SIEM_MAX_BYTES = 10 * 1024 * 1024;
export const EDR_MAX_BYTES = 5 * 1024 * 1024;
export const HEARTBEAT_MAX_BYTES = 64 * 1024;
const DECOMPRESS_CHUNK_BYTES = 64 * 1024;
// 2^24 = 16 MiB window cap safely covers <= 10 MiB payloads while blocking giant-window OOM frames.
const ZSTD_MAX_WINDOW_LOG = 24;

export const TELEMETRY_RATE_LIMIT_MAX_KEYS = 2_048;
const RATE_LIMIT_SWEEP_INTERVAL_MS = 60_000;

const SIEM_ALLOWED_MIMES = new Set([
  'application/x-ndjson',
  'application/ndjson',
  'application/json',
  'text/plain',
]);
const EDR_ALLOWED_MIMES = new Set([
  'application/x-ndjson',
  'application/ndjson',
  'application/json',
]);

export type TelemetryContentEncoding = 'identity' | 'gzip' | 'zstd';
export type TelemetryRateLimitScope = 'siem_ingest' | 'edr_ingest' | 'edr_heartbeat';
export type TelemetrySiemFormat = 'auto' | SiemParserFormat;

type SiemIngestFormatParam = Parameters<typeof ingestSiemRecords>[1]['format'];
type ZstdDecompressFactory = (options?: zlib.ZstdOptions) => zlib.ZstdDecompress;

export interface TokenBucketPolicy {
  readonly capacity: number;
  readonly refillPerMinute: number;
}

export interface TelemetryRateLimiterOptions {
  readonly maxEntries?: number | undefined;
  readonly siemIngest?: TokenBucketPolicy | undefined;
  readonly edrIngest?: TokenBucketPolicy | undefined;
  readonly edrHeartbeat?: TokenBucketPolicy | undefined;
}

export interface RateLimitDecision {
  readonly allowed: boolean;
  readonly limit: number;
  readonly remaining: number;
  readonly retryAfterSeconds: number;
}

export interface TelemetryIngestOptions {
  readonly rateLimiter?: TelemetryRateLimiter | undefined;
  readonly createZstdDecompress?: ZstdDecompressFactory | null | undefined;
}

export const DEFAULT_TELEMETRY_RATE_LIMITS: Readonly<{
  maxEntries: number;
  siemIngest: TokenBucketPolicy;
  edrIngest: TokenBucketPolicy;
  edrHeartbeat: TokenBucketPolicy;
}> = {
  maxEntries: TELEMETRY_RATE_LIMIT_MAX_KEYS,
  siemIngest: { capacity: 120, refillPerMinute: 120 },
  edrIngest: { capacity: 120, refillPerMinute: 120 },
  edrHeartbeat: { capacity: 600, refillPerMinute: 600 },
};

interface TokenBucketEntry {
  tokens: number;
  lastRefillMs: number;
  lastAccessMs: number;
  fullRefillMs: number;
}

function normalizePolicy(
  policy: TokenBucketPolicy,
  fallback: TokenBucketPolicy
): TokenBucketPolicy {
  const capacity =
    Number.isFinite(policy.capacity) && policy.capacity >= 1
      ? Math.floor(policy.capacity)
      : fallback.capacity;
  const refillPerMinute =
    Number.isFinite(policy.refillPerMinute) && policy.refillPerMinute > 0
      ? policy.refillPerMinute
      : fallback.refillPerMinute;
  return { capacity, refillPerMinute };
}

/**
 * Memory-bounded per-token token-bucket rate limiter with periodic idle sweep and LRU eviction.
 * Keyed by scope + opaque actor identifier so no raw token secret or hash is ever stored or logged.
 */
export class TelemetryRateLimiter {
  readonly #buckets = new Map<string, TokenBucketEntry>();
  readonly #maxEntries: number;
  readonly #policies: Readonly<Record<TelemetryRateLimitScope, TokenBucketPolicy>>;
  #lastSweepMs: number | null = null;

  constructor(options?: TelemetryRateLimiterOptions) {
    const requestedMax = options?.maxEntries ?? DEFAULT_TELEMETRY_RATE_LIMITS.maxEntries;
    this.#maxEntries =
      Number.isFinite(requestedMax) && requestedMax >= 1
        ? Math.floor(requestedMax)
        : DEFAULT_TELEMETRY_RATE_LIMITS.maxEntries;
    this.#policies = {
      siem_ingest: normalizePolicy(
        options?.siemIngest ?? DEFAULT_TELEMETRY_RATE_LIMITS.siemIngest,
        DEFAULT_TELEMETRY_RATE_LIMITS.siemIngest
      ),
      edr_ingest: normalizePolicy(
        options?.edrIngest ?? DEFAULT_TELEMETRY_RATE_LIMITS.edrIngest,
        DEFAULT_TELEMETRY_RATE_LIMITS.edrIngest
      ),
      edr_heartbeat: normalizePolicy(
        options?.edrHeartbeat ?? DEFAULT_TELEMETRY_RATE_LIMITS.edrHeartbeat,
        DEFAULT_TELEMETRY_RATE_LIMITS.edrHeartbeat
      ),
    };
  }

  get size(): number {
    return this.#buckets.size;
  }

  get maxEntries(): number {
    return this.#maxEntries;
  }

  reset(): void {
    this.#buckets.clear();
    this.#lastSweepMs = null;
  }

  sweep(nowMs: number): number {
    let removed = 0;
    for (const [key, entry] of this.#buckets) {
      if (nowMs - entry.lastAccessMs >= entry.fullRefillMs) {
        this.#buckets.delete(key);
        removed += 1;
      }
    }
    this.#lastSweepMs = nowMs;
    return removed;
  }

  consume(
    scope: TelemetryRateLimitScope,
    actorKey: string,
    nowMs: number,
    cost = 1
  ): RateLimitDecision {
    const policy = this.#policies[scope];
    const refillPerMs = policy.refillPerMinute / 60_000;
    const fullRefillMs = Math.max(
      RATE_LIMIT_SWEEP_INTERVAL_MS,
      Math.ceil(policy.capacity / refillPerMs)
    );

    if (this.#lastSweepMs === null || nowMs < this.#lastSweepMs) {
      this.#lastSweepMs = nowMs;
    } else if (
      this.#buckets.size > 0 &&
      nowMs - this.#lastSweepMs >= RATE_LIMIT_SWEEP_INTERVAL_MS
    ) {
      this.sweep(nowMs);
    }

    const key = `${scope}:${actorKey}`;
    let entry = this.#buckets.get(key);
    if (entry !== undefined) {
      // Refresh LRU ordering in O(1) using Map insertion order.
      this.#buckets.delete(key);
      this.#buckets.set(key, entry);
      if (nowMs > entry.lastRefillMs) {
        const elapsedMs = nowMs - entry.lastRefillMs;
        entry.tokens = Math.min(policy.capacity, entry.tokens + elapsedMs * refillPerMs);
        entry.lastRefillMs = nowMs;
      }
      if (nowMs > entry.lastAccessMs) {
        entry.lastAccessMs = nowMs;
      }
      entry.fullRefillMs = fullRefillMs;
    } else {
      if (this.#buckets.size >= this.#maxEntries) {
        this.sweep(nowMs);
      }
      while (this.#buckets.size >= this.#maxEntries) {
        const oldestKey = this.#buckets.keys().next().value;
        if (oldestKey === undefined) break;
        this.#buckets.delete(oldestKey);
      }
      entry = {
        tokens: policy.capacity,
        lastRefillMs: nowMs,
        lastAccessMs: nowMs,
        fullRefillMs,
      };
      this.#buckets.set(key, entry);
    }

    if (entry.tokens >= cost) {
      entry.tokens -= cost;
      return {
        allowed: true,
        limit: policy.capacity,
        remaining: Math.floor(entry.tokens),
        retryAfterSeconds: 0,
      };
    }

    const deficit = cost - entry.tokens;
    const waitMs = deficit / refillPerMs;
    const retryAfterSeconds = Math.max(1, Math.ceil(waitMs / 1000));
    return {
      allowed: false,
      limit: policy.capacity,
      remaining: 0,
      retryAfterSeconds,
    };
  }
}

let defaultTelemetryRateLimiter = new TelemetryRateLimiter();

export function configureTelemetryRateLimiter(options?: TelemetryRateLimiterOptions): void {
  defaultTelemetryRateLimiter = new TelemetryRateLimiter(options);
}

export function resetTelemetryRateLimiter(): void {
  defaultTelemetryRateLimiter = new TelemetryRateLimiter();
}

function telemetryActorRateLimitKey(actor: Actor): string {
  if (actor.kind === 'token') return `token:${actor.id}`;
  if (actor.kind === 'account') return `account:${actor.id}`;
  return 'system';
}

export function consumeTelemetryRateLimit(
  scope: TelemetryRateLimitScope,
  actor: Actor,
  now: Date,
  options?: TelemetryIngestOptions
): RateLimitDecision {
  const limiter = options?.rateLimiter ?? defaultTelemetryRateLimiter;
  return limiter.consume(scope, telemetryActorRateLimitKey(actor), now.getTime());
}

function enforceTelemetryRateLimit(
  c: Context,
  scope: TelemetryRateLimitScope,
  actor: Actor,
  now: Date,
  options?: TelemetryIngestOptions
) {
  const decision = consumeTelemetryRateLimit(scope, actor, now, options);
  if (!decision.allowed) {
    c.header('retry-after', String(decision.retryAfterSeconds));
    return c.json(
      { message: 'Telemetry ingest rate limit exceeded. Please wait before retrying.' },
      429
    );
  }
  return null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasControlOrMalformedChars(value: string): boolean {
  if (!value.isWellFormed()) return true;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function parseMime(c: Context): string | undefined {
  return c.req.header('content-type')?.split(';')[0]?.trim().toLowerCase();
}

type ParsedEncoding =
  | { readonly kind: 'ok'; readonly encoding: TelemetryContentEncoding }
  | { readonly kind: 'stacked' }
  | { readonly kind: 'unsupported' };

function parseEncoding(c: Context): ParsedEncoding {
  const raw = c.req.header('content-encoding');
  if (raw === undefined) return { kind: 'ok', encoding: 'identity' };
  const trimmed = raw.trim().toLowerCase();
  if (trimmed.length === 0) return { kind: 'ok', encoding: 'identity' };
  if (trimmed.includes(',')) return { kind: 'stacked' };
  if (trimmed === 'identity' || trimmed === 'gzip' || trimmed === 'zstd') {
    return { kind: 'ok', encoding: trimmed };
  }
  return { kind: 'unsupported' };
}

function resolveZstdFactory(options?: TelemetryIngestOptions): ZstdDecompressFactory | undefined {
  if (options?.createZstdDecompress === null) return undefined;
  if (typeof options?.createZstdDecompress === 'function') {
    return options.createZstdDecompress;
  }
  const candidate = (zlib as { createZstdDecompress?: unknown }).createZstdDecompress;
  return typeof candidate === 'function' ? (candidate as ZstdDecompressFactory) : undefined;
}

function buildZstdDecompressOptions(): zlib.ZstdOptions {
  const windowLogMaxKey = (zlib.constants as Record<string, number | undefined>)
    .ZSTD_d_windowLogMax;
  if (typeof windowLogMaxKey === 'number') {
    return {
      chunkSize: DECOMPRESS_CHUNK_BYTES,
      params: { [windowLogMaxKey]: ZSTD_MAX_WINDOW_LOG },
    };
  }
  return { chunkSize: DECOMPRESS_CHUNK_BYTES };
}

function parseSiemFormatParam(value: string): SiemIngestFormatParam | undefined {
  if (value === 'auto' || (SIEM_PARSER_FORMATS as readonly string[]).includes(value)) {
    return value as SiemIngestFormatParam;
  }
  return undefined;
}

export async function authenticateTelemetryActor(
  c: Context,
  access: Access,
  db: Sql,
  capability: string
): Promise<Extract<Actor, { kind: 'token' }>> {
  const actor = await access.actor(c, true);
  if (!permitsTelemetryIngestActor(actor)) {
    try {
      await writeAudit(db, {
        actor,
        capability,
        args: auditArgs({}),
        outcome: 'denied',
        errorCode: 'forbidden',
      });
    } catch {
      // Preserve forbidden status even if audit write fails.
    }
    throw new PanoptesError('forbidden', 'A collector or run-scoped service grant is required.');
  }
  return actor;
}

async function assertLiveTokenGrant(
  tx: TransactionSql,
  actor: Extract<Actor, { kind: 'token' }>,
  now: Date
): Promise<void> {
  if (!actor.collector) return;
  const [owner] = await tx`
    select id from accounts
    where id = ${actor.ownerAccountId}
      and role = 'admin'
      and disabled_at is null
    for share`;
  const [grant] = await tx`
    select id from api_tokens
    where id = ${actor.id}
      and owner_account_id = ${actor.ownerAccountId}
      and revoked_at is null
      and expires_at > ${now}
      and ci is null
      and collector is not distinct from ${actor.collector}::text
    for share`;
  if (!owner || !grant) {
    throw new PanoptesError('forbidden', 'The collector grant is no longer active.');
  }
}

interface DecodedTelemetryBody {
  readonly text: string;
  readonly compressedBytes: number;
  readonly decompressedBytes: number;
}

function isDecompressionLimitError(error: unknown): boolean {
  if (error instanceof BodyLimit) return true;
  if (!(error instanceof Error) || !('code' in error)) return false;
  const code = (error as { code?: unknown }).code;
  return code === 'ERR_BUFFER_TOO_LARGE' || code === 'ZSTD_error_frameParameter_windowTooLarge';
}

function decompressBoundedStream(
  raw: Buffer,
  createStream: () => zlib.Gunzip | zlib.ZstdDecompress,
  maxBytes: number
): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    let stream: zlib.Gunzip | zlib.ZstdDecompress | undefined;
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const fail = (error: unknown) => {
      if (settled) return;
      settled = true;
      stream?.destroy();
      reject(error instanceof Error ? error : new Error('Decompression failed.'));
    };

    try {
      stream = createStream();
      stream.on('data', (chunk: Buffer | Uint8Array) => {
        if (settled) return;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        totalBytes += buf.byteLength;
        if (totalBytes > maxBytes) {
          fail(new BodyLimit());
          return;
        }
        chunks.push(buf);
      });

      stream.on('end', () => {
        if (settled) return;
        settled = true;
        resolve(Buffer.concat(chunks, totalBytes));
      });

      stream.on('error', (error: Error) => {
        fail(error);
      });

      stream.end(raw);
    } catch (error) {
      fail(error);
    }
  });
}

async function readBoundedText(
  c: Context,
  maxBytes: number,
  encoding: TelemetryContentEncoding,
  invalidMessage: string,
  zstdFactory?: ZstdDecompressFactory
): Promise<DecodedTelemetryBody> {
  try {
    const raw = await boundedBody(c, maxBytes);
    const compressedBytes = raw.byteLength;
    let decoded: Buffer;
    if (encoding === 'gzip') {
      decoded = await decompressBoundedStream(
        raw,
        () => zlib.createGunzip({ chunkSize: DECOMPRESS_CHUNK_BYTES }),
        maxBytes
      );
    } else if (encoding === 'zstd') {
      if (!zstdFactory) {
        throw new PanoptesError('invalid_input', invalidMessage);
      }
      decoded = await decompressBoundedStream(
        raw,
        () => zstdFactory(buildZstdDecompressOptions()),
        maxBytes
      );
    } else {
      decoded = raw;
    }
    const text = new TextDecoder('utf-8', { fatal: true }).decode(decoded);
    return {
      text,
      compressedBytes,
      decompressedBytes: decoded.byteLength,
    };
  } catch (error) {
    if (isDecompressionLimitError(error)) {
      throw new BodyLimit();
    }
    throw new PanoptesError('invalid_input', invalidMessage);
  }
}

function splitNonEmptyLines(text: string): string[] {
  const lines: string[] = [];
  let start = 0;
  for (let i = 0; i <= text.length; i += 1) {
    if (i === text.length || text.charCodeAt(i) === 0x0a) {
      let end = i;
      if (end > start && text.charCodeAt(end - 1) === 0x0d) end -= 1;
      const line = text.slice(start, end).trim();
      if (line.length > 0) lines.push(line);
      start = i + 1;
    }
  }
  return lines;
}

async function recordTelemetryFailureAudit(
  db: Sql,
  actor: Extract<Actor, { kind: 'token' }> | undefined,
  capability: TelemetryIngestCapabilityName,
  error: unknown,
  receiptMeta: Readonly<Record<string, unknown>>
): Promise<void> {
  if (!actor) return;
  const errorCode: ErrorCode =
    error instanceof BodyLimit ? 'invalid_input' : publicError(error).code;
  const outcome = errorCode === 'forbidden' || errorCode === 'unauthenticated' ? 'denied' : 'error';
  try {
    await writeAudit(db, {
      actor,
      capability,
      args: auditArgs(
        redact({
          transport: 'http',
          ...receiptMeta,
          ...(error instanceof BodyLimit ? { payload_limit_exceeded: true } : {}),
        })
      ),
      outcome,
      errorCode,
    });
  } catch {
    // Preserve the original HTTP error response if failure auditing fails.
  }
}

function handleTelemetryError(c: Context, error: unknown, limitMessage: string) {
  if (error instanceof BodyLimit) {
    return c.json({ message: limitMessage }, 413);
  }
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

// ---------------------------------------------------------------------------
// POST /v1/siem/ingest
// ---------------------------------------------------------------------------

export async function receiveSiemIngest(
  c: Context,
  access: Access,
  db: Sql,
  now: () => Date,
  options?: TelemetryIngestOptions
) {
  const startedAt = performance.now();
  let actor: Extract<Actor, { kind: 'token' }> | undefined;
  const receiptMeta: Record<string, unknown> = {};
  try {
    actor = await authenticateTelemetryActor(c, access, db, 'siem.ingest');
    const rateLimited = enforceTelemetryRateLimit(c, 'siem_ingest', actor, now(), options);
    if (rateLimited) return rateLimited;

    const mime = parseMime(c);
    const parsedEncoding = parseEncoding(c);
    if (parsedEncoding.kind === 'stacked') {
      return c.json({ message: 'Stacked Content-Encoding values are not supported.' }, 415);
    }
    if (!mime || !SIEM_ALLOWED_MIMES.has(mime) || parsedEncoding.kind !== 'ok') {
      return c.json(
        {
          message:
            'Send application/x-ndjson, application/ndjson, application/json, or text/plain with gzip, zstd, or no compression.',
        },
        415
      );
    }
    const coding = parsedEncoding.encoding;
    receiptMeta.content_encoding = coding;
    const zstdFactory = coding === 'zstd' ? resolveZstdFactory(options) : undefined;
    if (coding === 'zstd' && !zstdFactory) {
      return c.json({ message: 'Zstandard compression is not supported by this runtime.' }, 415);
    }

    const queryFormat = c.req.query('format');
    let format: SiemIngestFormatParam = 'auto';
    if (queryFormat !== undefined) {
      const parsedFormat = parseSiemFormatParam(queryFormat);
      if (parsedFormat === undefined) {
        return c.json({ message: 'Unsupported SIEM format parameter.' }, 400);
      }
      format = parsedFormat;
    }
    receiptMeta.format = format;
    const querySourceName = c.req.query('source_name');
    if (querySourceName !== undefined && hasControlOrMalformedChars(querySourceName)) {
      return c.json(
        { message: 'source_name must not contain control characters or malformed Unicode.' },
        400
      );
    }
    let sourceName = querySourceName?.trim() || undefined;
    if (sourceName !== undefined) receiptMeta.source_name = sourceName;

    const body = await readBoundedText(
      c,
      SIEM_MAX_BYTES,
      coding,
      'Invalid SIEM telemetry payload.',
      zstdFactory
    );
    receiptMeta.compressed_bytes = body.compressedBytes;
    receiptMeta.decompressed_bytes = body.decompressedBytes;

    let records: (string | Record<string, unknown>)[];
    if (mime === 'application/json') {
      let parsed: unknown;
      try {
        parsed = JSON.parse(body.text);
      } catch {
        return c.json({ message: 'Malformed JSON body.' }, 400);
      }
      if (Array.isArray(parsed)) {
        if (parsed.length > SIEM_INGEST_BATCH_MAX) throw new BodyLimit();
        records = [];
        for (const item of parsed) {
          if (typeof item === 'string' || isRecord(item)) records.push(item);
          else return c.json({ message: 'SIEM records must be strings or JSON objects.' }, 400);
        }
      } else if (isRecord(parsed)) {
        if (Array.isArray(parsed.records)) {
          if (parsed.records.length > SIEM_INGEST_BATCH_MAX) throw new BodyLimit();
          if (typeof parsed.format === 'string') {
            const parsedFormat = parseSiemFormatParam(parsed.format);
            if (parsedFormat === undefined) {
              return c.json({ message: 'Unsupported SIEM format field.' }, 400);
            }
            format = parsedFormat;
          }
          if (typeof parsed.source_name === 'string') {
            if (hasControlOrMalformedChars(parsed.source_name)) {
              return c.json(
                {
                  message: 'source_name must not contain control characters or malformed Unicode.',
                },
                400
              );
            }
            if (parsed.source_name.trim().length > 0) {
              sourceName = parsed.source_name.trim();
            }
          }
          records = [];
          for (const item of parsed.records) {
            if (typeof item === 'string' || isRecord(item)) records.push(item);
            else return c.json({ message: 'SIEM records must be strings or JSON objects.' }, 400);
          }
        } else if (Array.isArray(parsed.Records)) {
          if (parsed.Records.length > SIEM_INGEST_BATCH_MAX) throw new BodyLimit();
          records = [];
          for (const item of parsed.Records) {
            if (isRecord(item)) records.push(item);
            else
              return c.json({ message: 'Cloud audit Records entries must be JSON objects.' }, 400);
          }
        } else {
          records = [parsed];
        }
      } else {
        return c.json({ message: 'Expected a JSON object or array.' }, 400);
      }
    } else {
      const lines = splitNonEmptyLines(body.text);
      if (lines.length > SIEM_INGEST_BATCH_MAX) throw new BodyLimit();
      records = lines;
    }

    if (records.length === 0) {
      return c.json({ message: 'Provide at least one SIEM record.' }, 400);
    }
    if (sourceName !== undefined) {
      if (hasControlOrMalformedChars(sourceName)) {
        return c.json(
          { message: 'source_name must not contain control characters or malformed Unicode.' },
          400
        );
      }
      if (sourceName.length > 120) {
        return c.json({ message: 'source_name must be at most 120 characters.' }, 400);
      }
      receiptMeta.source_name = sourceName;
    }
    receiptMeta.format = format;
    receiptMeta.received = records.length;

    const nonEmptyRecordCount = records.reduce(
      (count, item) => count + (typeof item !== 'string' || item.trim().length > 0 ? 1 : 0),
      0
    );

    const authenticatedActor = actor;
    const at = now();
    const signal = c.req.raw.signal;
    const output = await db.begin('read write', async (tx) => {
      if (signal.aborted) throw new PanoptesError('internal', 'Request aborted.');
      await tx`select set_config('statement_timeout', ${String(INVOKE_TIMEOUT_MS)}, true)`;
      await assertLiveTokenGrant(tx, authenticatedActor, at);
      const res = await ingestSiemRecords(
        tx,
        {
          format,
          ...(sourceName !== undefined ? { source_name: sourceName } : {}),
          records,
        },
        at,
        { pinCollector: authenticatedActor.collector }
      );
      const deduplicatedInBatch = Math.min(
        res.duplicates,
        Math.max(0, nonEmptyRecordCount - res.accepted - res.rejected)
      );
      await writeAudit(tx, {
        actor: authenticatedActor,
        capability: 'siem.ingest',
        args: auditArgs(
          redact({
            transport: 'http',
            format,
            ...(sourceName !== undefined ? { source_name: sourceName } : {}),
            content_encoding: coding,
            compressed_bytes: body.compressedBytes,
            decompressed_bytes: body.decompressedBytes,
            received: res.received,
            inserted: res.inserted,
            deduplicated_in_batch: deduplicatedInBatch,
          })
        ),
        outcome: 'ok',
        errorCode: null,
      });
      if (signal.aborted) throw new PanoptesError('internal', 'Request aborted.');
      return { res, deduplicatedInBatch };
    });

    const elapsedMs = Math.max(0, Math.round(performance.now() - startedAt));
    return c.json(
      {
        ...output.res,
        elapsed_ms: elapsedMs,
        content_encoding: coding,
        compressed_bytes: body.compressedBytes,
        decompressed_bytes: body.decompressedBytes,
        deduplicated_in_batch: output.deduplicatedInBatch,
      },
      200
    );
  } catch (error) {
    await recordTelemetryFailureAudit(db, actor, 'siem.ingest', error, receiptMeta);
    return handleTelemetryError(
      c,
      error,
      'Limit SIEM batches to 10 MiB before and after decoding and 10,000 records.'
    );
  }
}

// ---------------------------------------------------------------------------
// POST /v1/edr/ingest
// ---------------------------------------------------------------------------

export async function receiveEdrIngest(
  c: Context,
  access: Access,
  db: Sql,
  now: () => Date,
  options?: TelemetryIngestOptions
) {
  const startedAt = performance.now();
  let actor: Extract<Actor, { kind: 'token' }> | undefined;
  const receiptMeta: Record<string, unknown> = {};
  try {
    actor = await authenticateTelemetryActor(c, access, db, 'edr.ingest');
    const rateLimited = enforceTelemetryRateLimit(c, 'edr_ingest', actor, now(), options);
    if (rateLimited) return rateLimited;

    const mime = parseMime(c);
    const parsedEncoding = parseEncoding(c);
    if (parsedEncoding.kind === 'stacked') {
      return c.json({ message: 'Stacked Content-Encoding values are not supported.' }, 415);
    }
    if (!mime || !EDR_ALLOWED_MIMES.has(mime) || parsedEncoding.kind !== 'ok') {
      return c.json(
        {
          message:
            'Send application/x-ndjson, application/ndjson, or application/json with gzip, zstd, or no compression.',
        },
        415
      );
    }
    const coding = parsedEncoding.encoding;
    receiptMeta.content_encoding = coding;
    const zstdFactory = coding === 'zstd' ? resolveZstdFactory(options) : undefined;
    if (coding === 'zstd' && !zstdFactory) {
      return c.json({ message: 'Zstandard compression is not supported by this runtime.' }, 415);
    }

    const querySensorKey = c.req.query('sensor_key');
    if (querySensorKey !== undefined && hasControlOrMalformedChars(querySensorKey)) {
      return c.json(
        { message: 'sensor_key must not contain control characters or malformed Unicode.' },
        400
      );
    }
    let sensorKey = querySensorKey?.trim() || undefined;
    if (sensorKey !== undefined) receiptMeta.sensor_key = sensorKey;
    const queryProducer = c.req.query('producer');
    let producer: EdrProducer | undefined;
    if (queryProducer !== undefined) {
      if (!(EDR_PRODUCERS as readonly string[]).includes(queryProducer)) {
        return c.json({ message: 'Unsupported EDR producer parameter.' }, 400);
      }
      producer = queryProducer as EdrProducer;
      receiptMeta.producer = producer;
    }

    const body = await readBoundedText(
      c,
      EDR_MAX_BYTES,
      coding,
      'Invalid EDR telemetry payload.',
      zstdFactory
    );
    receiptMeta.compressed_bytes = body.compressedBytes;
    receiptMeta.decompressed_bytes = body.decompressedBytes;

    let events: unknown[];
    if (mime === 'application/json') {
      let parsed: unknown;
      try {
        parsed = JSON.parse(body.text);
      } catch {
        return c.json({ message: 'Malformed JSON body.' }, 400);
      }
      if (Array.isArray(parsed)) {
        if (parsed.length > EDR_INGEST_BATCH_MAX) throw new BodyLimit();
        events = parsed;
      } else if (isRecord(parsed)) {
        if (Array.isArray(parsed.events)) {
          if (parsed.events.length > EDR_INGEST_BATCH_MAX) throw new BodyLimit();
          if (typeof parsed.sensor_key === 'string') {
            if (hasControlOrMalformedChars(parsed.sensor_key)) {
              return c.json(
                { message: 'sensor_key must not contain control characters or malformed Unicode.' },
                400
              );
            }
            if (parsed.sensor_key.trim().length > 0) {
              sensorKey = parsed.sensor_key.trim();
            }
          }
          if (typeof parsed.producer === 'string') {
            if (!(EDR_PRODUCERS as readonly string[]).includes(parsed.producer)) {
              return c.json({ message: 'Unsupported EDR producer field.' }, 400);
            }
            producer = parsed.producer as EdrProducer;
          }
          events = parsed.events;
        } else {
          events = [parsed];
        }
      } else {
        return c.json({ message: 'Expected a JSON object or array.' }, 400);
      }
    } else {
      const lines = splitNonEmptyLines(body.text);
      if (lines.length > EDR_INGEST_BATCH_MAX) throw new BodyLimit();
      events = lines.map((line) => {
        if (line.startsWith('{')) {
          try {
            return JSON.parse(line) as unknown;
          } catch {
            return line;
          }
        }
        return line;
      });
    }

    if (events.length === 0) {
      return c.json({ message: 'Provide at least one EDR event.' }, 400);
    }
    if (sensorKey !== undefined) {
      if (hasControlOrMalformedChars(sensorKey)) {
        return c.json(
          { message: 'sensor_key must not contain control characters or malformed Unicode.' },
          400
        );
      }
      if (sensorKey.length > 200) {
        return c.json({ message: 'sensor_key must be at most 200 characters.' }, 400);
      }
      receiptMeta.sensor_key = sensorKey;
    }
    if (producer !== undefined) receiptMeta.producer = producer;
    receiptMeta.received = events.length;

    const authenticatedActor = actor;
    const at = now();
    const signal = c.req.raw.signal;
    const output = await db.begin('read write', async (tx) => {
      if (signal.aborted) throw new PanoptesError('internal', 'Request aborted.');
      await tx`select set_config('statement_timeout', ${String(INVOKE_TIMEOUT_MS)}, true)`;
      await assertLiveTokenGrant(tx, authenticatedActor, at);
      const res = await ingestEdrEvents(
        tx,
        {
          ...(sensorKey !== undefined ? { sensor_key: sensorKey } : {}),
          ...(producer !== undefined ? { producer } : {}),
          events,
        },
        at,
        { pinCollector: authenticatedActor.collector }
      );
      const deduplicatedInBatch = Math.min(
        res.duplicates,
        Math.max(0, res.received - res.accepted - res.rejected)
      );
      await writeAudit(tx, {
        actor: authenticatedActor,
        capability: 'edr.ingest',
        args: auditArgs(
          redact({
            transport: 'http',
            ...(sensorKey !== undefined ? { sensor_key: sensorKey } : {}),
            ...(producer !== undefined ? { producer } : {}),
            content_encoding: coding,
            compressed_bytes: body.compressedBytes,
            decompressed_bytes: body.decompressedBytes,
            received: res.received,
            inserted: res.inserted,
            deduplicated_in_batch: deduplicatedInBatch,
            detections_upserted: res.detections_upserted,
          })
        ),
        outcome: 'ok',
        errorCode: null,
      });
      if (signal.aborted) throw new PanoptesError('internal', 'Request aborted.');
      return { res, deduplicatedInBatch };
    });

    const elapsedMs = Math.max(0, Math.round(performance.now() - startedAt));
    return c.json(
      {
        ...output.res,
        elapsed_ms: elapsedMs,
        content_encoding: coding,
        compressed_bytes: body.compressedBytes,
        decompressed_bytes: body.decompressedBytes,
        deduplicated_in_batch: output.deduplicatedInBatch,
      },
      200
    );
  } catch (error) {
    await recordTelemetryFailureAudit(db, actor, 'edr.ingest', error, receiptMeta);
    return handleTelemetryError(
      c,
      error,
      'Limit EDR batches to 5 MiB before and after decoding and 5,000 events.'
    );
  }
}

// ---------------------------------------------------------------------------
// POST /v1/edr/heartbeat
// ---------------------------------------------------------------------------

export async function receiveEdrHeartbeat(
  c: Context,
  access: Access,
  db: Sql,
  now: () => Date,
  options?: TelemetryIngestOptions
) {
  let actor: Extract<Actor, { kind: 'token' }> | undefined;
  const receiptMeta: Record<string, unknown> = {};
  try {
    actor = await authenticateTelemetryActor(c, access, db, 'edr.heartbeat');
    const rateLimited = enforceTelemetryRateLimit(c, 'edr_heartbeat', actor, now(), options);
    if (rateLimited) return rateLimited;

    const mime = parseMime(c);
    const parsedEncoding = parseEncoding(c);
    if (parsedEncoding.kind === 'stacked') {
      return c.json({ message: 'Stacked Content-Encoding values are not supported.' }, 415);
    }
    if (
      mime !== 'application/json' ||
      parsedEncoding.kind !== 'ok' ||
      parsedEncoding.encoding !== 'identity'
    ) {
      return c.json({ message: 'Send uncompressed application/json for EDR heartbeats.' }, 415);
    }
    receiptMeta.content_encoding = 'identity';

    const body = await readBoundedText(
      c,
      HEARTBEAT_MAX_BYTES,
      'identity',
      'Invalid EDR heartbeat JSON.'
    );
    receiptMeta.compressed_bytes = body.compressedBytes;
    receiptMeta.decompressed_bytes = body.decompressedBytes;

    let rawJson: unknown;
    try {
      rawJson = JSON.parse(body.text);
    } catch {
      return c.json({ message: 'Malformed JSON body.' }, 400);
    }

    const parsed = edrHeartbeatInputSchema.safeParse(rawJson);
    if (!parsed.success) {
      return c.json({ message: 'Invalid EDR heartbeat fields.' }, 400);
    }
    receiptMeta.sensor_key = parsed.data.sensor_key;
    receiptMeta.producer = parsed.data.producer;
    receiptMeta.status = parsed.data.status;

    const authenticatedActor = actor;
    const at = now();
    const signal = c.req.raw.signal;
    const output = await db.begin('read write', async (tx) => {
      if (signal.aborted) throw new PanoptesError('internal', 'Request aborted.');
      await tx`select set_config('statement_timeout', ${String(INVOKE_TIMEOUT_MS)}, true)`;
      await assertLiveTokenGrant(tx, authenticatedActor, at);
      const res = await recordEdrHeartbeat(tx, parsed.data, at, {
        pinCollector: authenticatedActor.collector,
      });
      await writeAudit(tx, {
        actor: authenticatedActor,
        capability: 'edr.heartbeat',
        args: auditArgs(
          redact({
            transport: 'http',
            sensor_key: res.sensor_key,
            producer: parsed.data.producer,
            status: res.status,
          })
        ),
        outcome: 'ok',
        errorCode: null,
      });
      if (signal.aborted) throw new PanoptesError('internal', 'Request aborted.');
      return res;
    });

    return c.json(output, 200);
  } catch (error) {
    await recordTelemetryFailureAudit(db, actor, 'edr.heartbeat', error, receiptMeta);
    return handleTelemetryError(c, error, 'Limit EDR heartbeat payloads to 64 KiB.');
  }
}

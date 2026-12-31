import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { gzipSync, zstdCompressSync } from 'node:zlib';
import { Hono } from 'hono';
import { mintToken, type Actor } from '@panoptes/capabilities';
import { SIEM_PARSER_FORMATS } from '@panoptes/core';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { afterEach, describe, expect, it } from 'vitest';
import { Access } from './auth.js';
import { createApp, type RequestLogLine } from './app.js';
import { cookieName } from './session.js';
import { startServer } from './server.js';
import {
  DEFAULT_TELEMETRY_RATE_LIMITS,
  TELEMETRY_RATE_LIMIT_MAX_KEYS,
  TelemetryRateLimiter,
  configureTelemetryRateLimiter,
  receiveEdrHeartbeat,
  receiveEdrIngest,
  receiveSiemIngest,
  resetTelemetryRateLimiter,
} from './telemetry-ingest.js';

interface SiemReceipt {
  received: number;
  accepted: number;
  inserted: number;
  duplicates: number;
  rejected: number;
  ioc_hits: number;
  rule_hits: number;
  elapsed_ms: number;
  content_encoding: 'identity' | 'gzip' | 'zstd';
  compressed_bytes: number;
  decompressed_bytes: number;
  deduplicated_in_batch: number;
}

interface EdrReceipt {
  received: number;
  accepted: number;
  inserted: number;
  duplicates: number;
  rejected: number;
  detections_upserted: number;
  runtime_finding_links: number;
  elapsed_ms: number;
  content_encoding: 'identity' | 'gzip' | 'zstd';
  compressed_bytes: number;
  decompressed_bytes: number;
  deduplicated_in_batch: number;
}

async function seedTokens(db: Sql, now: Date) {
  const adminId = randomUUID();
  await db`
    insert into accounts (id, email, role, display_name)
    values (${adminId}, ${`${adminId}@example.test`}, 'admin', 'Telemetry Admin')`;

  const expiresAt = new Date(now.getTime() + 3_600_000);

  const runTok = mintToken();
  const [runRow] = await db<{ id: string }[]>`
    insert into api_tokens (owner_account_id, name, token_hash, prefix, scopes, expires_at)
    values (${adminId}, 'run-tok', ${runTok.hash}, ${runTok.prefix}, array['run']::text[], ${expiresAt})
    returning id::text as id`;

  const readTok = mintToken();
  await db`
    insert into api_tokens (owner_account_id, name, token_hash, prefix, scopes, expires_at)
    values (${adminId}, 'read-tok', ${readTok.hash}, ${readTok.prefix}, array['read']::text[], ${expiresAt})`;

  const collectorTok = mintToken();
  const [collectorRow] = await db<{ id: string }[]>`
    insert into api_tokens (owner_account_id, name, token_hash, prefix, scopes, expires_at, collector)
    values (${adminId}, 'collector-tok', ${collectorTok.hash}, ${collectorTok.prefix}, array['run']::text[], ${expiresAt}, 'northwind-edge')
    returning id::text as id`;

  const ciTok = mintToken();
  await db`
    insert into api_tokens (owner_account_id, name, token_hash, prefix, scopes, expires_at, ci)
    values (
      ${adminId},
      'ci-tok',
      ${ciTok.hash},
      ${ciTok.prefix},
      array['run']::text[],
      ${expiresAt},
      ${db.json({ purpose: 'report', repository: 'demo/api-service', workspace: 'default', branch: 'main' })}
    )`;

  const sessionToken = randomBytes(32).toString('base64url');
  const sessionHash = createHash('sha256').update(sessionToken).digest('hex');
  await db`
    insert into sessions (account_id, token_hash, created_at, expires_at, last_seen_at)
    values (${adminId}, ${sessionHash}, ${now}, ${expiresAt}, ${now})`;

  return {
    adminId,
    adminCookie: `${cookieName}=${sessionToken}`,
    run: `Bearer ${runTok.token}`,
    runRaw: runTok.token,
    runPrefix: runTok.prefix,
    runHash: runTok.hash,
    runId: runRow!.id,
    read: `Bearer ${readTok.token}`,
    collector: `Bearer ${collectorTok.token}`,
    collectorId: collectorRow!.id,
    ci: `Bearer ${ciTok.token}`,
  };
}

afterEach(() => {
  resetTelemetryRateLimiter();
});

describe('TelemetryRateLimiter', () => {
  it('enforces per-token burst, refill, scope isolation, and bounded LRU/sweep eviction', () => {
    expect(DEFAULT_TELEMETRY_RATE_LIMITS.maxEntries).toBe(TELEMETRY_RATE_LIMIT_MAX_KEYS);
    expect(DEFAULT_TELEMETRY_RATE_LIMITS.siemIngest.capacity).toBe(120);
    expect(DEFAULT_TELEMETRY_RATE_LIMITS.edrIngest.capacity).toBe(120);
    expect(DEFAULT_TELEMETRY_RATE_LIMITS.edrHeartbeat.capacity).toBe(600);

    const limiter = new TelemetryRateLimiter({
      maxEntries: 8,
      siemIngest: { capacity: 2, refillPerMinute: 2 },
      edrIngest: { capacity: 1, refillPerMinute: 6 },
      edrHeartbeat: { capacity: 3, refillPerMinute: 60 },
    });

    const t0 = 1_700_000_000_000;
    // Token A consumes 2 SIEM burst tokens, then gets blocked with 30s Retry-After.
    expect(limiter.consume('siem_ingest', 'token:a', t0)).toEqual({
      allowed: true,
      limit: 2,
      remaining: 1,
      retryAfterSeconds: 0,
    });
    expect(limiter.consume('siem_ingest', 'token:a', t0)).toEqual({
      allowed: true,
      limit: 2,
      remaining: 0,
      retryAfterSeconds: 0,
    });
    const blocked = limiter.consume('siem_ingest', 'token:a', t0);
    expect(blocked).toEqual({
      allowed: false,
      limit: 2,
      remaining: 0,
      retryAfterSeconds: 30,
    });

    // Different token and different scope remain unaffected.
    expect(limiter.consume('siem_ingest', 'token:b', t0).allowed).toBe(true);
    expect(limiter.consume('edr_ingest', 'token:a', t0).allowed).toBe(true);
    expect(limiter.consume('edr_heartbeat', 'token:a', t0).allowed).toBe(true);

    // Backward clock skew never breaks the bucket or produces NaN.
    const skewed = limiter.consume('siem_ingest', 'token:a', t0 - 5_000);
    expect(skewed.allowed).toBe(false);
    expect(Number.isInteger(skewed.retryAfterSeconds)).toBe(true);
    expect(skewed.retryAfterSeconds).toBe(30);

    // Halfway refill (15s) still blocks with 15s remaining; full 30s refill restores 1 token.
    expect(limiter.consume('siem_ingest', 'token:a', t0 + 15_000)).toEqual({
      allowed: false,
      limit: 2,
      remaining: 0,
      retryAfterSeconds: 15,
    });
    expect(limiter.consume('siem_ingest', 'token:a', t0 + 30_000)).toEqual({
      allowed: true,
      limit: 2,
      remaining: 0,
      retryAfterSeconds: 0,
    });

    // High-cardinality flood stays strictly capped at maxEntries via LRU eviction,
    // while recently touched hot keys survive eviction of older cold keys.
    expect(limiter.consume('siem_ingest', 'token:hot', t0 + 30_000).allowed).toBe(true);
    expect(limiter.consume('siem_ingest', 'token:hot', t0 + 30_000).allowed).toBe(true);
    expect(limiter.consume('siem_ingest', 'token:hot', t0 + 30_000).allowed).toBe(false);

    for (let i = 0; i < 64; i += 1) {
      if (i % 4 === 0) {
        // Keep token:hot recently accessed so LRU evicts cold flood keys instead.
        expect(limiter.consume('siem_ingest', 'token:hot', t0 + 30_000 + i).allowed).toBe(false);
      }
      limiter.consume('siem_ingest', `token:flood-${i}`, t0 + 30_000 + i);
      expect(limiter.size).toBeLessThanOrEqual(8);
    }
    expect(limiter.size).toBe(8);
    expect(limiter.consume('siem_ingest', 'token:hot', t0 + 30_064).allowed).toBe(false);

    // Periodic stale sweep clears entries after full refill window passes.
    const swept = limiter.sweep(t0 + 300_000);
    expect(swept).toBe(8);
    expect(limiter.size).toBe(0);
  });
});

describe('Zstandard runtime availability guard', () => {
  it('returns clean HTTP 415 when zstd decompression is unavailable at runtime', async () => {
    const fakeActor: Actor = {
      kind: 'token',
      id: randomUUID(),
      ownerAccountId: randomUUID(),
      prefix: 'pan_test',
      scopes: ['run'],
    };
    const fakeAccess = {
      actor: () => Promise.resolve(fakeActor),
    } as unknown as Access;
    const unusedDb = {} as unknown as Sql;
    const now = () => new Date('2026-12-20T12:00:00.000Z');
    const rateLimiter = new TelemetryRateLimiter();

    const app = new Hono();
    app.post('/v1/siem/ingest', (c) =>
      receiveSiemIngest(c, fakeAccess, unusedDb, now, {
        rateLimiter,
        createZstdDecompress: null,
      })
    );
    app.post('/v1/edr/ingest', (c) =>
      receiveEdrIngest(c, fakeAccess, unusedDb, now, {
        rateLimiter,
        createZstdDecompress: null,
      })
    );

    const zstdBody = zstdCompressSync(Buffer.from('{"records":[]}', 'utf8'));
    for (const path of ['/v1/siem/ingest', '/v1/edr/ingest']) {
      const res = await app.fetch(
        new Request(`http://127.0.0.1${path}`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'content-encoding': 'zstd',
          },
          body: zstdBody,
        })
      );
      expect(res.status).toBe(415);
      const payload = (await res.json()) as { message: string };
      expect(payload.message.toLowerCase()).toContain('zstandard');
    }
  });
});

describe('HTTP telemetry ingest endpoints', () => {
  it('ingests SIEM NDJSON+gzip+zstd, EDR JSON+NDJSON+zstd, and EDR heartbeats with auth, pinning, limits, 405/413/415, observability receipts, and audit logging', () =>
    withRuntimeTestDb(async (db) => {
      const now = new Date('2026-12-20T12:00:00.000Z');
      const logs: RequestLogLine[] = [];
      const service = await startServer({
        db,
        log: (line) => logs.push(line),
        hostname: '127.0.0.1',
        port: 0,
        now: () => now,
      });
      const origin = `http://127.0.0.1:${service.port}`;
      const tokens = await seedTokens(db, now);

      try {
        // 1. Method enforcement (405)
        for (const path of ['/v1/siem/ingest', '/v1/edr/ingest', '/v1/edr/heartbeat']) {
          const res = await fetch(origin + path, { method: 'GET' });
          expect(res.status).toBe(405);
          expect(res.headers.get('cache-control')).toBe('no-store');
        }

        // 2. Auth enforcement (401 unauthenticated, 403 read/ci token)
        expect(
          (
            await fetch(`${origin}/v1/siem/ingest`, {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({ records: [] }),
            })
          ).status
        ).toBe(401);

        expect(
          (
            await fetch(`${origin}/v1/siem/ingest`, {
              method: 'POST',
              headers: { authorization: tokens.read, 'content-type': 'application/json' },
              body: JSON.stringify({ records: [] }),
            })
          ).status
        ).toBe(403);

        expect(
          (
            await fetch(`${origin}/v1/edr/ingest`, {
              method: 'POST',
              headers: { authorization: tokens.ci, 'content-type': 'application/json' },
              body: JSON.stringify({ events: [] }),
            })
          ).status
        ).toBe(403);

        // 3. Unsupported Content-Type, unknown Content-Encoding, and stacked encodings (415)
        expect(
          (
            await fetch(`${origin}/v1/siem/ingest`, {
              method: 'POST',
              headers: { authorization: tokens.run, 'content-type': 'application/xml' },
              body: '<log/>',
            })
          ).status
        ).toBe(415);

        for (const badEncoding of [
          'gzip, zstd',
          'zstd, gzip',
          'gzip, gzip',
          'zstd, identity',
          'br',
        ]) {
          expect(
            (
              await fetch(`${origin}/v1/siem/ingest`, {
                method: 'POST',
                headers: {
                  authorization: tokens.run,
                  'content-type': 'application/x-ndjson',
                  'content-encoding': badEncoding,
                },
                body: 'CEF:0|Northwind|EdgeWAF|1.0|100|SQLi|8|src=203.0.113.56 act=blocked',
              })
            ).status
          ).toBe(415);

          expect(
            (
              await fetch(`${origin}/v1/edr/ingest`, {
                method: 'POST',
                headers: {
                  authorization: tokens.run,
                  'content-type': 'application/x-ndjson',
                  'content-encoding': badEncoding,
                },
                body: '{}',
              })
            ).status
          ).toBe(415);
        }

        for (const hbEncoding of ['gzip', 'zstd', 'gzip, zstd']) {
          expect(
            (
              await fetch(`${origin}/v1/edr/heartbeat`, {
                method: 'POST',
                headers: {
                  authorization: tokens.run,
                  'content-type': 'application/json',
                  'content-encoding': hbEncoding,
                },
                body:
                  hbEncoding === 'zstd'
                    ? zstdCompressSync(Buffer.from('{}'))
                    : gzipSync(Buffer.from('{}')),
              })
            ).status
          ).toBe(415);
        }

        // 4. Oversize body, gzip bomb, zstd bomb (413), and corrupt zstd stream (400)
        const bigHeartbeat = JSON.stringify({
          sensor_key: 's1',
          producer: 'panoptes_ebpf',
          hostname: 'host.example.com',
          sensor_version: '1.0.0',
          labels: { pad: 'a'.repeat(70_000) },
        });
        expect(
          (
            await fetch(`${origin}/v1/edr/heartbeat`, {
              method: 'POST',
              headers: { authorization: tokens.run, 'content-type': 'application/json' },
              body: bigHeartbeat,
            })
          ).status
        ).toBe(413);

        // Gzip bomb expanding past 5 MiB EDR limit (highly compressible zeros/spaces)
        const edrGzipBomb = gzipSync(Buffer.alloc(6 * 1024 * 1024, 0x20));
        expect(edrGzipBomb.byteLength).toBeLessThan(100_000);
        expect(
          (
            await fetch(`${origin}/v1/edr/ingest`, {
              method: 'POST',
              headers: {
                authorization: tokens.run,
                'content-type': 'application/x-ndjson',
                'content-encoding': 'gzip',
              },
              body: edrGzipBomb,
            })
          ).status
        ).toBe(413);

        // Zstd bomb expanding past 10 MiB SIEM limit
        const siemZstdBomb = zstdCompressSync(Buffer.alloc(11 * 1024 * 1024, 0x20));
        expect(siemZstdBomb.byteLength).toBeLessThan(10_000);
        expect(
          (
            await fetch(`${origin}/v1/siem/ingest`, {
              method: 'POST',
              headers: {
                authorization: tokens.run,
                'content-type': 'application/x-ndjson',
                'content-encoding': 'zstd',
              },
              body: siemZstdBomb,
            })
          ).status
        ).toBe(413);

        // Zstd bomb expanding past 5 MiB EDR limit
        const edrZstdBomb = zstdCompressSync(Buffer.alloc(6 * 1024 * 1024, 0x20));
        expect(edrZstdBomb.byteLength).toBeLessThan(10_000);
        expect(
          (
            await fetch(`${origin}/v1/edr/ingest`, {
              method: 'POST',
              headers: {
                authorization: tokens.run,
                'content-type': 'application/x-ndjson',
                'content-encoding': 'zstd',
              },
              body: edrZstdBomb,
            })
          ).status
        ).toBe(413);

        // Corrupt zstd frame returns clean HTTP 400
        expect(
          (
            await fetch(`${origin}/v1/siem/ingest`, {
              method: 'POST',
              headers: {
                authorization: tokens.run,
                'content-type': 'application/x-ndjson',
                'content-encoding': 'zstd',
              },
              body: Buffer.from('not-a-valid-zstd-frame'),
            })
          ).status
        ).toBe(400);

        // 4b. Control chars, NUL bytes, and lone surrogates in source_name / sensor_key return clean HTTP 400 (never 503)
        expect(
          (
            await fetch(`${origin}/v1/siem/ingest?source_name=waf%00stream`, {
              method: 'POST',
              headers: { authorization: tokens.run, 'content-type': 'application/json' },
              body: JSON.stringify({
                records: ['CEF:0|Northwind|EdgeWAF|1.0|100|SQLi|8|src=203.0.113.56 act=blocked'],
              }),
            })
          ).status
        ).toBe(400);

        expect(
          (
            await fetch(`${origin}/v1/siem/ingest`, {
              method: 'POST',
              headers: { authorization: tokens.run, 'content-type': 'application/json' },
              body: JSON.stringify({
                source_name: 'waf\u0000stream',
                records: ['CEF:0|Northwind|EdgeWAF|1.0|100|SQLi|8|src=203.0.113.56 act=blocked'],
              }),
            })
          ).status
        ).toBe(400);

        expect(
          (
            await fetch(`${origin}/v1/siem/ingest`, {
              method: 'POST',
              headers: { authorization: tokens.run, 'content-type': 'application/json' },
              body: '{"source_name":"waf\\uD800stream","records":["CEF:0|Northwind|EdgeWAF|1.0|100|SQLi|8|src=203.0.113.56 act=blocked"]}',
            })
          ).status
        ).toBe(400);

        expect(
          (
            await fetch(`${origin}/v1/edr/ingest?sensor_key=node%0001`, {
              method: 'POST',
              headers: { authorization: tokens.run, 'content-type': 'application/json' },
              body: JSON.stringify({
                events: [
                  {
                    producer: 'panoptes_ebpf',
                    event_kind: 'process_exec',
                    host: 'edge-01.example.com',
                    observed_at: now.toISOString(),
                    pid: 10,
                    ppid: 1,
                    uid: 0,
                    gid: 0,
                    comm: 'sh',
                  },
                ],
              }),
            })
          ).status
        ).toBe(400);

        expect(
          (
            await fetch(`${origin}/v1/edr/ingest`, {
              method: 'POST',
              headers: { authorization: tokens.run, 'content-type': 'application/json' },
              body: JSON.stringify({
                sensor_key: 'node\n01',
                events: [
                  {
                    producer: 'panoptes_ebpf',
                    event_kind: 'process_exec',
                    host: 'edge-01.example.com',
                    observed_at: now.toISOString(),
                    pid: 10,
                    ppid: 1,
                    uid: 0,
                    gid: 0,
                    comm: 'sh',
                  },
                ],
              }),
            })
          ).status
        ).toBe(400);

        expect(
          (
            await fetch(`${origin}/v1/edr/ingest`, {
              method: 'POST',
              headers: { authorization: tokens.run, 'content-type': 'application/json' },
              body: `{"sensor_key":"node\\uD80001","events":[{"producer":"panoptes_ebpf","event_kind":"process_exec","host":"edge-01.example.com","observed_at":"${now.toISOString()}","pid":10,"ppid":1,"uid":0,"gid":0,"comm":"sh"}]}`,
            })
          ).status
        ).toBe(400);

        // 4c. Dynamic SIEM format validation accepts 'auto' and every SIEM_PARSER_FORMATS value and rejects unknown values
        expect(
          (
            await fetch(`${origin}/v1/siem/ingest?format=unsupported_custom_fmt`, {
              method: 'POST',
              headers: { authorization: tokens.run, 'content-type': 'application/x-ndjson' },
              body: 'CEF:0|Northwind|EdgeWAF|1.0|100|SQLi|8|src=203.0.113.56 act=blocked',
            })
          ).status
        ).toBe(400);

        for (const fmt of ['auto', ...SIEM_PARSER_FORMATS]) {
          const fmtRes = await fetch(
            `${origin}/v1/siem/ingest?format=${encodeURIComponent(fmt)}&source_name=fmt-check`,
            {
              method: 'POST',
              headers: { authorization: tokens.run, 'content-type': 'application/json' },
              body: JSON.stringify({ records: [] }),
            }
          );
          // Reaches empty-batch check (not "Unsupported SIEM format parameter.")
          expect(fmtRes.status).toBe(400);
          const fmtErr = (await fmtRes.json()) as { message: string };
          expect(fmtErr.message).toBe('Provide at least one SIEM record.');
        }

        // 5. Collector token pins sensor_key namespace on /v1/edr/heartbeat
        const hbRes = await fetch(`${origin}/v1/edr/heartbeat`, {
          method: 'POST',
          headers: { authorization: tokens.collector, 'content-type': 'application/json' },
          body: JSON.stringify({
            sensor_key: 'node-01',
            producer: 'panoptes_ebpf',
            hostname: 'edge-01.example.com',
            os_kernel: '6.8.0',
            arch: 'amd64',
            sensor_version: '1.4.0',
            status: 'online',
            ebpf_programs: ['sched_process_exec'],
          }),
        });
        expect(hbRes.status).toBe(200);
        const hbBody = (await hbRes.json()) as { sensor_key: string; status: string };
        expect(hbBody.sensor_key).toBe('northwind-edge:node-01');
        expect(hbBody.status).toBe('online');

        // 6. Gzipped NDJSON ingest on /v1/siem/ingest with collector source_name pinning and receipt fields
        const ndjsonLines = [
          JSON.stringify({
            RayID: 'ray-http-001',
            EdgeStartTimestamp: new Date(now.getTime() - 10_000).toISOString(),
            ClientIP: '203.0.113.55',
            ClientRequestHost: 'api.example.com',
            ClientRequestMethod: 'GET',
            ClientRequestURI: '/.env',
            EdgeResponseStatus: 403,
            FirewallMatchesActions: ['block'],
            FirewallMatchesRuleIDs: ['waf-probe-01'],
          }),
          'CEF:0|Northwind|EdgeWAF|1.0|100|SQLi Blocked|8|src=203.0.113.56 dst=198.51.100.2 act=blocked',
        ].join('\n');

        const gzipSiemRaw = Buffer.from(ndjsonLines, 'utf8');
        const gzipSiemBody = gzipSync(gzipSiemRaw);
        const siemRes = await fetch(`${origin}/v1/siem/ingest?source_name=waf-stream`, {
          method: 'POST',
          headers: {
            authorization: tokens.collector,
            'content-type': 'application/x-ndjson',
            'content-encoding': 'gzip',
          },
          body: gzipSiemBody,
        });
        expect(siemRes.status).toBe(200);
        const siemBody = (await siemRes.json()) as SiemReceipt;
        expect(siemBody.received).toBe(2);
        expect(siemBody.accepted).toBe(2);
        expect(siemBody.inserted).toBe(2);
        expect(siemBody.content_encoding).toBe('gzip');
        expect(siemBody.compressed_bytes).toBe(gzipSiemBody.byteLength);
        expect(siemBody.decompressed_bytes).toBe(gzipSiemRaw.byteLength);
        expect(siemBody.deduplicated_in_batch).toBe(0);
        expect(siemBody.elapsed_ms).toBeGreaterThanOrEqual(0);

        const storedSiem = await db<{ source_name: string }[]>`
          select source_name from public.siem_events order by id`;
        expect(storedSiem.every((row) => row.source_name.startsWith('northwind-edge:'))).toBe(true);

        // 6b. Zstd NDJSON ingest on /v1/siem/ingest with explicit format + in-batch duplicate accounting
        const cefLineA =
          'CEF:0|Northwind|EdgeWAF|1.0|101|XSS Blocked|7|src=203.0.113.60 dst=198.51.100.3 act=blocked';
        const cefLineB =
          'CEF:0|Northwind|EdgeWAF|1.0|102|Path Traversal Blocked|8|src=203.0.113.61 dst=198.51.100.4 act=blocked';
        const zstdSiemPlain = Buffer.from(
          [cefLineA, cefLineA, cefLineB, cefLineA].join('\n'),
          'utf8'
        );
        const zstdSiemCompressed = zstdCompressSync(zstdSiemPlain);
        expect(zstdSiemCompressed.byteLength).toBeLessThan(zstdSiemPlain.byteLength);

        const zstdSiemRes = await fetch(
          `${origin}/v1/siem/ingest?format=cef&source_name=waf-zstd`,
          {
            method: 'POST',
            headers: {
              authorization: tokens.collector,
              'content-type': 'application/x-ndjson',
              'content-encoding': 'zstd',
            },
            body: zstdSiemCompressed,
          }
        );
        expect(zstdSiemRes.status).toBe(200);
        const zstdSiemBody = (await zstdSiemRes.json()) as SiemReceipt;
        expect(zstdSiemBody.received).toBe(4);
        expect(zstdSiemBody.accepted).toBe(2);
        expect(zstdSiemBody.inserted).toBe(2);
        expect(zstdSiemBody.duplicates).toBe(2);
        expect(zstdSiemBody.deduplicated_in_batch).toBe(2);
        expect(zstdSiemBody.content_encoding).toBe('zstd');
        expect(zstdSiemBody.compressed_bytes).toBe(zstdSiemCompressed.byteLength);
        expect(zstdSiemBody.decompressed_bytes).toBe(zstdSiemPlain.byteLength);
        expect(zstdSiemBody.elapsed_ms).toBeGreaterThanOrEqual(0);

        // Re-sending the exact same batch distinguishes in-batch dupes (2) from total dupes (4).
        const replaySiemRes = await fetch(
          `${origin}/v1/siem/ingest?format=cef&source_name=waf-zstd`,
          {
            method: 'POST',
            headers: {
              authorization: tokens.collector,
              'content-type': 'application/x-ndjson',
              'content-encoding': 'ZSTD',
            },
            body: zstdSiemCompressed,
          }
        );
        expect(replaySiemRes.status).toBe(200);
        const replaySiemBody = (await replaySiemRes.json()) as SiemReceipt;
        expect(replaySiemBody.received).toBe(4);
        expect(replaySiemBody.accepted).toBe(2);
        expect(replaySiemBody.inserted).toBe(0);
        expect(replaySiemBody.duplicates).toBe(4);
        expect(replaySiemBody.deduplicated_in_batch).toBe(2);
        expect(replaySiemBody.content_encoding).toBe('zstd');

        // JSON envelope with zstd, mixed valid/duplicate/rejected/blank entries accounts accurately.
        const cefLineC =
          'CEF:0|Northwind|EdgeWAF|1.0|103|SSRF Blocked|9|src=203.0.113.62 dst=198.51.100.5 act=blocked';
        const zstdJsonPlain = Buffer.from(
          JSON.stringify({
            format: 'cef',
            source_name: 'waf-zstd-json',
            records: ['   ', cefLineC, cefLineC, 'not-a-cef-record'],
          }),
          'utf8'
        );
        const zstdJsonCompressed = zstdCompressSync(zstdJsonPlain);
        const zstdJsonRes = await fetch(`${origin}/v1/siem/ingest`, {
          method: 'POST',
          headers: {
            authorization: tokens.collector,
            'content-type': 'application/json',
            'content-encoding': 'zstd',
          },
          body: zstdJsonCompressed,
        });
        expect(zstdJsonRes.status).toBe(200);
        const zstdJsonBody = (await zstdJsonRes.json()) as SiemReceipt;
        expect(zstdJsonBody.received).toBe(4);
        expect(zstdJsonBody.accepted).toBe(1);
        expect(zstdJsonBody.inserted).toBe(1);
        expect(zstdJsonBody.rejected).toBe(1);
        expect(zstdJsonBody.duplicates).toBe(1);
        expect(zstdJsonBody.deduplicated_in_batch).toBe(1);
        expect(zstdJsonBody.content_encoding).toBe('zstd');
        expect(zstdJsonBody.compressed_bytes).toBe(zstdJsonCompressed.byteLength);
        expect(zstdJsonBody.decompressed_bytes).toBe(zstdJsonPlain.byteLength);

        // 7. NDJSON ingest on /v1/edr/ingest triggers deterministic detection with identity receipt
        const edrNdjson = [
          JSON.stringify({
            producer: 'panoptes_ebpf',
            event_kind: 'process_exec',
            host: 'edge-01.example.com',
            observed_at: new Date(now.getTime() - 20_000).toISOString(),
            pid: 300,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: 'node',
            exe: '/usr/bin/node',
          }),
          JSON.stringify({
            producer: 'panoptes_ebpf',
            event_kind: 'process_exec',
            host: 'edge-01.example.com',
            observed_at: new Date(now.getTime() - 10_000).toISOString(),
            pid: 301,
            ppid: 300,
            uid: 1000,
            gid: 1000,
            comm: 'sh',
            exe: '/bin/sh',
            cmdline: 'sh -c id',
          }),
        ].join('\n');

        const edrRes = await fetch(`${origin}/v1/edr/ingest?sensor_key=node-01`, {
          method: 'POST',
          headers: {
            authorization: tokens.collector,
            'content-type': 'application/x-ndjson',
          },
          body: edrNdjson,
        });
        expect(edrRes.status).toBe(200);
        const edrBody = (await edrRes.json()) as EdrReceipt;
        expect(edrBody.inserted).toBe(2);
        expect(edrBody.detections_upserted).toBeGreaterThanOrEqual(1);
        expect(edrBody.content_encoding).toBe('identity');
        expect(edrBody.compressed_bytes).toBe(Buffer.byteLength(edrNdjson, 'utf8'));
        expect(edrBody.decompressed_bytes).toBe(Buffer.byteLength(edrNdjson, 'utf8'));
        expect(edrBody.deduplicated_in_batch).toBe(0);
        expect(edrBody.elapsed_ms).toBeGreaterThanOrEqual(0);

        // 7b. Zstd EDR NDJSON ingest with duplicate raw_digest in the same batch
        const dupDigest = 'a'.repeat(64);
        const uniqDigest = 'b'.repeat(64);
        const edrZstdPlain = Buffer.from(
          [
            JSON.stringify({
              producer: 'panoptes_ebpf',
              event_kind: 'process_exec',
              host: 'edge-02.example.com',
              observed_at: new Date(now.getTime() - 5_000).toISOString(),
              pid: 400,
              ppid: 1,
              uid: 1000,
              gid: 1000,
              comm: 'python3',
              exe: '/usr/bin/python3',
              raw_digest: dupDigest,
            }),
            JSON.stringify({
              producer: 'panoptes_ebpf',
              event_kind: 'process_exec',
              host: 'edge-02.example.com',
              observed_at: new Date(now.getTime() - 5_000).toISOString(),
              pid: 400,
              ppid: 1,
              uid: 1000,
              gid: 1000,
              comm: 'python3',
              exe: '/usr/bin/python3',
              raw_digest: dupDigest,
            }),
            JSON.stringify({
              producer: 'panoptes_ebpf',
              event_kind: 'process_exec',
              host: 'edge-02.example.com',
              observed_at: new Date(now.getTime() - 4_000).toISOString(),
              pid: 401,
              ppid: 400,
              uid: 1000,
              gid: 1000,
              comm: 'curl',
              exe: '/usr/bin/curl',
              raw_digest: uniqDigest,
            }),
          ].join('\n'),
          'utf8'
        );
        const edrZstdCompressed = zstdCompressSync(edrZstdPlain);
        expect(edrZstdCompressed.byteLength).toBeLessThan(edrZstdPlain.byteLength);

        const edrZstdRes = await fetch(`${origin}/v1/edr/ingest?sensor_key=node-01`, {
          method: 'POST',
          headers: {
            authorization: tokens.collector,
            'content-type': 'application/x-ndjson',
            'content-encoding': 'zstd',
          },
          body: edrZstdCompressed,
        });
        expect(edrZstdRes.status).toBe(200);
        const edrZstdBody = (await edrZstdRes.json()) as EdrReceipt;
        expect(edrZstdBody.received).toBe(3);
        expect(edrZstdBody.accepted).toBe(2);
        expect(edrZstdBody.inserted).toBe(2);
        expect(edrZstdBody.duplicates).toBe(1);
        expect(edrZstdBody.deduplicated_in_batch).toBe(1);
        expect(edrZstdBody.content_encoding).toBe('zstd');
        expect(edrZstdBody.compressed_bytes).toBe(edrZstdCompressed.byteLength);
        expect(edrZstdBody.decompressed_bytes).toBe(edrZstdPlain.byteLength);
        expect(edrZstdBody.elapsed_ms).toBeGreaterThanOrEqual(0);

        // 8. Verify request logs classify all 3 routes under surface='api' and audit_log recorded them
        expect(logs.some((line) => line.surface === 'api' && line.status === 200)).toBe(true);
        const audits = await db<{ capability: string; outcome: string }[]>`
          select capability, outcome from audit_log
          where capability in ('siem.ingest', 'edr.ingest', 'edr.heartbeat')
          order by id`;
        expect(audits).toEqual(
          expect.arrayContaining([
            { capability: 'edr.heartbeat', outcome: 'ok' },
            { capability: 'siem.ingest', outcome: 'ok' },
            { capability: 'edr.ingest', outcome: 'ok' },
            { capability: 'siem.ingest', outcome: 'denied' },
            { capability: 'edr.ingest', outcome: 'denied' },
          ])
        );
      } finally {
        await service.stop(500);
      }
    }));

  it('enforces per-token rate limiting (429 + numeric Retry-After) without leaking token material', () =>
    withRuntimeTestDb(async (db) => {
      let currentNow = new Date('2026-12-20T12:00:00.000Z');
      configureTelemetryRateLimiter({
        siemIngest: { capacity: 2, refillPerMinute: 2 },
        edrIngest: { capacity: 1, refillPerMinute: 1 },
        edrHeartbeat: { capacity: 2, refillPerMinute: 4 },
      });

      const service = await startServer({
        db,
        log: () => {},
        hostname: '127.0.0.1',
        port: 0,
        now: () => currentNow,
      });
      const origin = `http://127.0.0.1:${service.port}`;
      const tokens = await seedTokens(db, currentNow);

      const postSiem = (auth: string, seq: number) =>
        fetch(`${origin}/v1/siem/ingest?source_name=rl-test`, {
          method: 'POST',
          headers: { authorization: auth, 'content-type': 'application/x-ndjson' },
          body: `CEF:0|Northwind|EdgeWAF|1.0|${200 + seq}|Probe ${seq}|5|src=203.0.113.${10 + seq} act=logged`,
        });

      const postEdr = (auth: string, pid: number) =>
        fetch(`${origin}/v1/edr/ingest`, {
          method: 'POST',
          headers: { authorization: auth, 'content-type': 'application/json' },
          body: JSON.stringify({
            events: [
              {
                producer: 'panoptes_ebpf',
                event_kind: 'process_exec',
                host: 'edge-rl.example.com',
                observed_at: currentNow.toISOString(),
                pid,
                ppid: 1,
                uid: 1000,
                gid: 1000,
                comm: 'env',
              },
            ],
          }),
        });

      const postHeartbeat = (auth: string) =>
        fetch(`${origin}/v1/edr/heartbeat`, {
          method: 'POST',
          headers: { authorization: auth, 'content-type': 'application/json' },
          body: JSON.stringify({
            sensor_key: 'rl-sensor-01',
            producer: 'panoptes_ebpf',
            hostname: 'edge-rl.example.com',
            sensor_version: '1.4.0',
          }),
        });

      try {
        // SIEM ingest: 2 allowed for run token, 3rd returns 429 with numeric Retry-After=30
        expect((await postSiem(tokens.run, 1)).status).toBe(200);
        expect((await postSiem(tokens.run, 2)).status).toBe(200);
        const siem429 = await postSiem(tokens.run, 3);
        expect(siem429.status).toBe(429);
        const siemRetryAfter = siem429.headers.get('retry-after');
        expect(siemRetryAfter).toMatch(/^[1-9][0-9]*$/);
        expect(Number(siemRetryAfter)).toBe(30);
        const siem429Text = await siem429.text();
        expect(siem429Text).not.toContain(tokens.runRaw);
        expect(siem429Text).not.toContain(tokens.runPrefix);
        expect(siem429Text).not.toContain(tokens.runHash);
        expect(siem429Text).not.toContain(tokens.runId);

        // Collector token is isolated in its own per-token bucket and succeeds immediately.
        expect((await postSiem(tokens.collector, 4)).status).toBe(200);

        // EDR ingest has its own endpoint bucket: 1 allowed for run token, 2nd returns 429 with Retry-After=60.
        expect((await postEdr(tokens.run, 501)).status).toBe(200);
        const edr429 = await postEdr(tokens.run, 502);
        expect(edr429.status).toBe(429);
        expect(edr429.headers.get('retry-after')).toBe('60');

        // EDR heartbeat has its own endpoint bucket: 2 allowed, 3rd returns 429 with Retry-After=15.
        expect((await postHeartbeat(tokens.run)).status).toBe(200);
        expect((await postHeartbeat(tokens.run)).status).toBe(200);
        const hb429 = await postHeartbeat(tokens.run);
        expect(hb429.status).toBe(429);
        expect(hb429.headers.get('retry-after')).toBe('15');

        // Advancing mocked clock by 30 seconds refills 1 SIEM token without sleeping.
        currentNow = new Date(currentNow.getTime() + 30_000);
        expect((await postSiem(tokens.run, 5)).status).toBe(200);
      } finally {
        resetTelemetryRateLimiter();
        await service.stop(500);
      }
    }));

  it('sends the time left when failed credentials block a peer, and keeps 5 seconds for an outage', () =>
    withRuntimeTestDb(async (db) => {
      const start = new Date('2026-12-19T12:00:00Z');
      const clock = { now: start };
      const tokens = await seedTokens(db, start);
      const desk = (database: Sql) =>
        createApp({
          db: database,
          now: () => clock.now,
          log: () => {},
          mcp: {
            publicUrl: new URL('http://127.0.0.1:58080'),
            allowedOrigins: [],
            port: () => 58080,
          },
        });
      const app = desk(db);
      const paths = ['/v1/logs', '/v1/siem/ingest', '/v1/edr/ingest', '/v1/edr/heartbeat'];
      const send = async (path: string, authorization: string, target = app) => {
        const response = await target.request('http://127.0.0.1:58080' + path, {
          method: 'POST',
          headers: { authorization, 'content-type': 'application/json' },
          body: '{}',
        });
        return [response.status, response.headers.get('retry-after')];
      };
      for (let i = 0; i < 10; i++)
        expect(await send('/v1/logs', 'Bearer unknown')).toEqual([401, null]);
      expect(await send('/v1/logs', 'Bearer unknown')).toEqual([429, '60']);
      clock.now = new Date(start.getTime() + 45_000);
      for (const path of paths) expect(await send(path, tokens.collector)).toEqual([429, '15']);

      const offline = desk((() => Promise.reject(new Error('offline'))) as unknown as Sql);
      for (const path of paths)
        expect(await send(path, tokens.collector, offline)).toEqual([503, '5']);
    }));

  it('enforces separated listener guards: allows clientsOnly and blocks public gateway and OIDC browser listeners', () =>
    withRuntimeTestDb(async (db) => {
      const now = new Date('2026-12-20T12:00:00.000Z');
      const tokens = await seedTokens(db, now);
      const baseMcp = {
        publicUrl: new URL('https://desk.example.com'),
        allowedOrigins: [] as readonly string[],
        port: () => 8787,
      };

      // A. clientsOnly listener MUST allow /v1/siem/ingest, /v1/edr/ingest, /v1/edr/heartbeat
      const clientApp = createApp({
        db,
        now: () => now,
        log: () => {},
        mcp: { ...baseMcp, publicUrl: new URL('http://127.0.0.1:8787') },
        clientsOnly: { browserOrigin: 'https://desk.example.com' },
      });

      const clientHb = await clientApp.fetch(
        new Request('http://127.0.0.1:8787/v1/edr/heartbeat', {
          method: 'POST',
          headers: {
            host: '127.0.0.1:8787',
            authorization: tokens.run,
            'content-type': 'application/json',
          },
          body: JSON.stringify({
            sensor_key: 'private-listener-sensor',
            producer: 'panoptes_ebpf',
            hostname: 'internal.example.com',
            sensor_version: '1.0.0',
          }),
        })
      );
      expect(clientHb.status).toBe(200);

      // B. Public gateway (Cloudflare Access) listener MUST block all 3 telemetry intake paths
      const gatewayApp = createApp({
        db,
        now: () => now,
        log: () => {},
        mcp: baseMcp,
        cloudflare: {
          verify: () =>
            Promise.resolve({
              email: 'admin@example.com',
              subject: 'sub-1',
              issuedAt: new Date(now.getTime() - 10_000),
              expiresAt: new Date(now.getTime() + 60_000),
            }),
        },
      });

      for (const path of ['/v1/siem/ingest', '/v1/edr/ingest', '/v1/edr/heartbeat']) {
        const res = await gatewayApp.fetch(
          new Request(`https://desk.example.com${path}`, {
            method: 'POST',
            headers: {
              host: 'desk.example.com',
              'content-type': 'application/json',
            },
            body: '{}',
          })
        );
        expect(res.status).toBe(403);
      }

      // C. Public OIDC listener with separated clientPort MUST block all 3 telemetry intake paths
      const oidcApp = createApp({
        db,
        now: () => now,
        log: () => {},
        mcp: baseMcp,
        clientPort: 8788,
        oidc: {
          label: 'Example IdP',
          issuer: 'https://idp.example.com',
          startAuthorization: () =>
            Promise.resolve({
              authorizeUrl: 'https://idp.example.com/auth',
              cookieValue: 'sealed-state',
            }),
          completeCallback: () => Promise.resolve({ refused: 'missing_state' }),
        },
      });

      for (const path of ['/v1/siem/ingest', '/v1/edr/ingest', '/v1/edr/heartbeat']) {
        const res = await oidcApp.fetch(
          new Request(`https://desk.example.com${path}`, {
            method: 'POST',
            headers: {
              host: 'desk.example.com',
              'content-type': 'application/json',
            },
            body: '{}',
          })
        );
        expect(res.status).toBe(403);
      }
    }));

  it('writes separate failure audit rows outside rolled-back transactions for all three telemetry ingest endpoints without leaking raw payloads', () =>
    withRuntimeTestDb(async (db) => {
      const baseNow = new Date('2026-12-20T12:00:00.000Z');
      const tokens = await seedTokens(db, baseNow);
      const rawSiemSentinel = 'RAW_SIEM_PAYLOAD_DO_NOT_AUDIT_918273';
      const rawEdrSentinel = 'RAW_EDR_CMDLINE_DO_NOT_AUDIT_465738';
      const rawHbSentinel = 'RAW_HB_LABEL_DO_NOT_AUDIT_102938';

      // A. Roll back real PG17 transactions after ingest helpers run (simulating DB commit/helper failure)
      //    and verify data + inside-tx ok audit rolled back while outside-tx failure audit persisted.
      const rollbackDb = new Proxy(db, {
        get(target, prop, receiver) {
          if (prop === 'begin') {
            return (mode: string, fn: (tx: unknown) => Promise<unknown>) =>
              target.begin(mode, async (tx) => {
                await fn(tx);
                throw new Error('simulated post-ingest transaction failure');
              });
          }
          return Reflect.get(target, prop, receiver) as unknown;
        },
      });

      const access = new Access({
        db,
        now: () => baseNow,
        publicOrigin: 'http://127.0.0.1:8787',
      });
      const rollbackApp = new Hono();
      rollbackApp.post('/v1/siem/ingest', (c) =>
        receiveSiemIngest(c, access, rollbackDb, () => baseNow, {
          rateLimiter: new TelemetryRateLimiter(),
        })
      );
      rollbackApp.post('/v1/edr/ingest', (c) =>
        receiveEdrIngest(c, access, rollbackDb, () => baseNow, {
          rateLimiter: new TelemetryRateLimiter(),
        })
      );
      rollbackApp.post('/v1/edr/heartbeat', (c) =>
        receiveEdrHeartbeat(c, access, rollbackDb, () => baseNow, {
          rateLimiter: new TelemetryRateLimiter(),
        })
      );

      const siemFailRes = await rollbackApp.fetch(
        new Request('http://127.0.0.1:8787/v1/siem/ingest?format=cef&source_name=rollback-waf', {
          method: 'POST',
          headers: {
            authorization: tokens.run,
            'content-type': 'application/x-ndjson',
          },
          body: `CEF:0|Northwind|EdgeWAF|1.0|999|${rawSiemSentinel}|8|src=203.0.113.88 act=blocked`,
        })
      );
      expect(siemFailRes.status).toBe(503);

      const edrFailRes = await rollbackApp.fetch(
        new Request(
          'http://127.0.0.1:8787/v1/edr/ingest?sensor_key=rb-node-01&producer=panoptes_ebpf',
          {
            method: 'POST',
            headers: {
              authorization: tokens.run,
              'content-type': 'application/json',
            },
            body: JSON.stringify({
              events: [
                {
                  producer: 'panoptes_ebpf',
                  event_kind: 'process_exec',
                  host: 'rb-host.example.com',
                  observed_at: baseNow.toISOString(),
                  pid: 700,
                  ppid: 1,
                  uid: 0,
                  gid: 0,
                  comm: 'sh',
                  cmdline: rawEdrSentinel,
                },
              ],
            }),
          }
        )
      );
      expect(edrFailRes.status).toBe(503);

      const hbFailRes = await rollbackApp.fetch(
        new Request('http://127.0.0.1:8787/v1/edr/heartbeat', {
          method: 'POST',
          headers: {
            authorization: tokens.run,
            'content-type': 'application/json',
          },
          body: JSON.stringify({
            sensor_key: 'rb-hb-node-01',
            producer: 'panoptes_ebpf',
            hostname: 'rb-hb.example.com',
            sensor_version: '1.4.0',
            labels: { secret_note: rawHbSentinel },
          }),
        })
      );
      expect(hbFailRes.status).toBe(503);

      // Rolled-back transactions MUST NOT have committed telemetry rows or 'ok' audit rows.
      expect(await db`select id from public.siem_events`).toHaveLength(0);
      expect(await db`select id from public.edr_events`).toHaveLength(0);
      expect(await db`select id from public.edr_sensors`).toHaveLength(0);

      const failAudits = await db<
        {
          capability: string;
          actor_kind: string;
          actor_id: string | null;
          outcome: string;
          error_code: string | null;
          args: Record<string, unknown>;
        }[]
      >`
        select capability, actor_kind, actor_id::text as actor_id, outcome, error_code, args
        from audit_log
        where capability in ('siem.ingest', 'edr.ingest', 'edr.heartbeat')
        order by id`;

      expect(failAudits).toHaveLength(3);
      expect(failAudits.map((row) => [row.capability, row.outcome, row.error_code])).toEqual([
        ['siem.ingest', 'error', 'internal'],
        ['edr.ingest', 'error', 'internal'],
        ['edr.heartbeat', 'error', 'internal'],
      ]);
      for (const row of failAudits) {
        expect(row.actor_kind).toBe('token');
        expect(row.actor_id).toBe(tokens.runId);
        expect((row.args.input as Record<string, unknown>).transport).toBe('http');
      }
      expect(failAudits[0]?.args.input).toMatchObject({
        transport: 'http',
        format: 'cef',
        source_name: 'rollback-waf',
        content_encoding: 'identity',
        received: 1,
      });
      expect(failAudits[1]?.args.input).toMatchObject({
        transport: 'http',
        sensor_key: 'rb-node-01',
        producer: 'panoptes_ebpf',
        content_encoding: 'identity',
        received: 1,
      });
      expect(failAudits[2]?.args.input).toMatchObject({
        transport: 'http',
        sensor_key: 'rb-hb-node-01',
        producer: 'panoptes_ebpf',
        status: 'online',
      });

      const serializedArgs = JSON.stringify(failAudits);
      expect(serializedArgs).not.toContain(rawSiemSentinel);
      expect(serializedArgs).not.toContain(rawEdrSentinel);
      expect(serializedArgs).not.toContain(rawHbSentinel);

      // B. Mid-flight assertLiveTokenGrant failure (collector token expires between auth and tx)
      //    returns 403 and writes a separate 'denied'/'forbidden' audit row outside the transaction
      //    for all three handlers.
      const expiredNow = new Date(baseNow.getTime() + 7_200_000);
      const grantAccess = new Access({
        db,
        now: () => baseNow,
        publicOrigin: 'http://127.0.0.1:8787',
      });
      const grantApp = new Hono();
      grantApp.post('/v1/siem/ingest', (c) =>
        receiveSiemIngest(c, grantAccess, db, () => expiredNow, {
          rateLimiter: new TelemetryRateLimiter(),
        })
      );
      grantApp.post('/v1/edr/ingest', (c) =>
        receiveEdrIngest(c, grantAccess, db, () => expiredNow, {
          rateLimiter: new TelemetryRateLimiter(),
        })
      );
      grantApp.post('/v1/edr/heartbeat', (c) =>
        receiveEdrHeartbeat(c, grantAccess, db, () => expiredNow, {
          rateLimiter: new TelemetryRateLimiter(),
        })
      );

      expect(
        (
          await grantApp.fetch(
            new Request('http://127.0.0.1:8787/v1/siem/ingest?source_name=revoked-waf', {
              method: 'POST',
              headers: {
                authorization: tokens.collector,
                'content-type': 'application/x-ndjson',
              },
              body: `CEF:0|Northwind|EdgeWAF|1.0|998|${rawSiemSentinel}|8|src=203.0.113.89 act=blocked`,
            })
          )
        ).status
      ).toBe(403);

      expect(
        (
          await grantApp.fetch(
            new Request('http://127.0.0.1:8787/v1/edr/ingest?sensor_key=revoked-node', {
              method: 'POST',
              headers: {
                authorization: tokens.collector,
                'content-type': 'application/json',
              },
              body: JSON.stringify({
                events: [
                  {
                    producer: 'panoptes_ebpf',
                    event_kind: 'process_exec',
                    host: 'revoked.example.com',
                    observed_at: baseNow.toISOString(),
                    pid: 701,
                    ppid: 1,
                    uid: 0,
                    gid: 0,
                    comm: 'sh',
                    cmdline: rawEdrSentinel,
                  },
                ],
              }),
            })
          )
        ).status
      ).toBe(403);

      expect(
        (
          await grantApp.fetch(
            new Request('http://127.0.0.1:8787/v1/edr/heartbeat', {
              method: 'POST',
              headers: {
                authorization: tokens.collector,
                'content-type': 'application/json',
              },
              body: JSON.stringify({
                sensor_key: 'revoked-hb-node',
                producer: 'panoptes_ebpf',
                hostname: 'revoked.example.com',
                sensor_version: '1.4.0',
                labels: { secret_note: rawHbSentinel },
              }),
            })
          )
        ).status
      ).toBe(403);

      const deniedAudits = await db<
        {
          capability: string;
          actor_id: string | null;
          outcome: string;
          error_code: string | null;
          args: Record<string, unknown>;
        }[]
      >`
        select capability, actor_id::text as actor_id, outcome, error_code, args
        from audit_log
        where actor_id = ${tokens.collectorId}::uuid
        order by id`;
      expect(deniedAudits.map((row) => [row.capability, row.outcome, row.error_code])).toEqual([
        ['siem.ingest', 'denied', 'forbidden'],
        ['edr.ingest', 'denied', 'forbidden'],
        ['edr.heartbeat', 'denied', 'forbidden'],
      ]);
      const deniedSerialized = JSON.stringify(deniedAudits);
      expect(deniedSerialized).not.toContain(rawSiemSentinel);
      expect(deniedSerialized).not.toContain(rawEdrSentinel);
      expect(deniedSerialized).not.toContain(rawHbSentinel);

      // C. If the failure audit write itself fails, the original HTTP error status is never masked.
      const brokenAuditDb = Object.assign(
        () => Promise.reject(new Error('audit_log unavailable')),
        {
          begin: () => Promise.reject(new Error('primary tx failed')),
          json: (val: unknown) => val,
        }
      ) as unknown as Sql;
      const fakeAccess = {
        actor: () =>
          Promise.resolve({
            kind: 'token',
            id: tokens.runId,
            ownerAccountId: tokens.adminId,
            prefix: tokens.runPrefix,
            scopes: ['run'],
          } satisfies Actor),
      } as unknown as Access;
      const maskedApp = new Hono();
      maskedApp.post('/v1/siem/ingest', (c) =>
        receiveSiemIngest(c, fakeAccess, brokenAuditDb, () => baseNow, {
          rateLimiter: new TelemetryRateLimiter(),
        })
      );
      const maskedRes = await maskedApp.fetch(
        new Request('http://127.0.0.1:8787/v1/siem/ingest', {
          method: 'POST',
          headers: { 'content-type': 'application/x-ndjson' },
          body: 'CEF:0|Northwind|EdgeWAF|1.0|100|SQLi|8|src=203.0.113.56 act=blocked',
        })
      );
      expect(maskedRes.status).toBe(503);
    }));

  it('enforces telemetry intake restrictions on generic /api/v1/capabilities/{siem.ingest,edr.ingest,edr.heartbeat} with zero bypass', () =>
    withRuntimeTestDb(async (db) => {
      const now = new Date('2026-12-20T12:00:00.000Z');
      const tokens = await seedTokens(db, now);
      const service = await startServer({
        db,
        log: () => {},
        hostname: '127.0.0.1',
        port: 0,
        now: () => now,
      });
      const origin = `http://127.0.0.1:${service.port}`;

      const siemPayload = {
        format: 'cef',
        source_name: 'cap-waf',
        records: ['CEF:0|Northwind|EdgeWAF|1.0|301|SQLi Blocked|8|src=203.0.113.71 act=blocked'],
      };
      const edrPayload = {
        sensor_key: 'cap-node-01',
        producer: 'panoptes_ebpf',
        events: [
          {
            producer: 'panoptes_ebpf',
            event_kind: 'process_exec',
            host: 'cap-host.example.com',
            observed_at: now.toISOString(),
            pid: 901,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: 'node',
          },
        ],
      };
      const hbPayload = {
        sensor_key: 'cap-node-01',
        producer: 'panoptes_ebpf',
        hostname: 'cap-host.example.com',
        sensor_version: '1.4.0',
      };

      const capCases: Array<[string, Record<string, unknown>]> = [
        ['siem.ingest', siemPayload],
        ['edr.ingest', edrPayload],
        ['edr.heartbeat', hbPayload],
      ];

      try {
        // 1. Browser session discovery hides telemetry ingest capabilities; collector still gets [].
        const browserCapsRes = await fetch(`${origin}/api/v1/capabilities`, {
          headers: { cookie: tokens.adminCookie },
        });
        expect(browserCapsRes.status).toBe(200);
        const browserCaps = (await browserCapsRes.json()) as {
          capabilities: Array<{ name: string }>;
        };
        const browserCapNames = browserCaps.capabilities.map((cap) => cap.name);
        expect(browserCapNames).not.toContain('siem.ingest');
        expect(browserCapNames).not.toContain('edr.ingest');
        expect(browserCapNames).not.toContain('edr.heartbeat');

        const collectorCapsRes = await fetch(`${origin}/api/v1/capabilities`, {
          headers: { authorization: tokens.collector },
        });
        expect(collectorCapsRes.status).toBe(200);
        expect(await collectorCapsRes.json()).toEqual({ capabilities: [] });

        // 2. Standalone /api/v1/capabilities/{siem.ingest,edr.ingest,edr.heartbeat} rejects:
        //    - unauthenticated (401)
        //    - browser admin session cookie (401, service Bearer required)
        //    - read-scoped service token (403)
        //    - CI token with run scope (403)
        for (const [capName, payload] of capCases) {
          expect(
            (
              await fetch(`${origin}/api/v1/capabilities/${capName}`, {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify(payload),
              })
            ).status,
            `${capName} unauth`
          ).toBe(401);

          expect(
            (
              await fetch(`${origin}/api/v1/capabilities/${capName}`, {
                method: 'POST',
                headers: {
                  cookie: tokens.adminCookie,
                  origin,
                  'content-type': 'application/json',
                },
                body: JSON.stringify(payload),
              })
            ).status,
            `${capName} browser cookie`
          ).toBe(401);

          expect(
            (
              await fetch(`${origin}/api/v1/capabilities/${capName}`, {
                method: 'POST',
                headers: {
                  authorization: tokens.read,
                  'content-type': 'application/json',
                },
                body: JSON.stringify(payload),
              })
            ).status,
            `${capName} read token`
          ).toBe(403);

          expect(
            (
              await fetch(`${origin}/api/v1/capabilities/${capName}`, {
                method: 'POST',
                headers: {
                  authorization: tokens.ci,
                  'content-type': 'application/json',
                },
                body: JSON.stringify(payload),
              })
            ).status,
            `${capName} ci token`
          ).toBe(403);
        }

        // 3. Collector token succeeds with namespace pinning; run-scoped non-CI token succeeds too.
        const colHbRes = await fetch(`${origin}/api/v1/capabilities/edr.heartbeat`, {
          method: 'POST',
          headers: { authorization: tokens.collector, 'content-type': 'application/json' },
          body: JSON.stringify(hbPayload),
        });
        expect(colHbRes.status).toBe(200);
        const colHbJson = (await colHbRes.json()) as { result: { sensor_key: string } };
        expect(colHbJson.result.sensor_key).toBe('northwind-edge:cap-node-01');

        const colSiemRes = await fetch(`${origin}/api/v1/capabilities/siem.ingest`, {
          method: 'POST',
          headers: { authorization: tokens.collector, 'content-type': 'application/json' },
          body: JSON.stringify(siemPayload),
        });
        expect(colSiemRes.status).toBe(200);
        const colSiemJson = (await colSiemRes.json()) as { result: { inserted: number } };
        expect(colSiemJson.result.inserted).toBe(1);
        const [pinnedRow] = await db<{ source_name: string }[]>`
          select source_name from public.siem_events order by id desc limit 1`;
        expect(pinnedRow?.source_name.startsWith('northwind-edge:')).toBe(true);

        const runEdrRes = await fetch(`${origin}/api/v1/capabilities/edr.ingest`, {
          method: 'POST',
          headers: { authorization: tokens.run, 'content-type': 'application/json' },
          body: JSON.stringify(edrPayload),
        });
        expect(runEdrRes.status).toBe(200);
        const runEdrJson = (await runEdrRes.json()) as { result: { inserted: number } };
        expect(runEdrJson.result.inserted).toBe(1);

        // 4. Rate limiter is shared across /v1/* and /api/v1/capabilities/* (no rate-limit bypass).
        configureTelemetryRateLimiter({
          siemIngest: { capacity: 1, refillPerMinute: 1 },
          edrIngest: { capacity: 1, refillPerMinute: 1 },
          edrHeartbeat: { capacity: 1, refillPerMinute: 1 },
        });
        expect(
          (
            await fetch(`${origin}/api/v1/capabilities/edr.heartbeat`, {
              method: 'POST',
              headers: { authorization: tokens.run, 'content-type': 'application/json' },
              body: JSON.stringify(hbPayload),
            })
          ).status
        ).toBe(200);
        const cap429 = await fetch(`${origin}/api/v1/capabilities/edr.heartbeat`, {
          method: 'POST',
          headers: { authorization: tokens.run, 'content-type': 'application/json' },
          body: JSON.stringify(hbPayload),
        });
        expect(cap429.status).toBe(429);
        expect(cap429.headers.get('retry-after')).toMatch(/^[1-9][0-9]*$/);
        resetTelemetryRateLimiter();

        // 5. Separated listener guards block /api/v1/capabilities/{siem.ingest,edr.ingest,edr.heartbeat}
        //    (including percent-encoded dot variants) on public gateway and OIDC browser listeners,
        //    while allowing them on the private clientsOnly listener with valid Bearer auth.
        const baseMcp = {
          publicUrl: new URL('https://desk.example.com'),
          allowedOrigins: [] as readonly string[],
          port: () => 8787,
        };

        const gatewayApp = createApp({
          db,
          now: () => now,
          log: () => {},
          mcp: baseMcp,
          cloudflare: {
            verify: () =>
              Promise.resolve({
                email: 'admin@example.com',
                subject: 'sub-1',
                issuedAt: new Date(now.getTime() - 10_000),
                expiresAt: new Date(now.getTime() + 60_000),
              }),
          },
        });

        const oidcApp = createApp({
          db,
          now: () => now,
          log: () => {},
          mcp: baseMcp,
          clientPort: 8788,
          oidc: {
            label: 'Example IdP',
            issuer: 'https://idp.example.com',
            startAuthorization: () =>
              Promise.resolve({
                authorizeUrl: 'https://idp.example.com/auth',
                cookieValue: 'sealed-state',
              }),
            completeCallback: () => Promise.resolve({ refused: 'missing_state' }),
          },
        });

        const blockedPaths = [
          '/api/v1/capabilities/siem.ingest',
          '/api/v1/capabilities/edr.ingest',
          '/api/v1/capabilities/edr.heartbeat',
          '/api/v1/capabilities/siem%2Eingest',
          '/api/v1/capabilities/edr%2Eingest',
          '/api/v1/capabilities/edr%2Eheartbeat',
        ];

        for (const path of blockedPaths) {
          const gwRes = await gatewayApp.fetch(
            new Request(`https://desk.example.com${path}`, {
              method: 'POST',
              headers: {
                host: 'desk.example.com',
                cookie: tokens.adminCookie,
                origin: 'https://desk.example.com',
                'content-type': 'application/json',
              },
              body: JSON.stringify(hbPayload),
            })
          );
          expect(gwRes.status, `gateway ${path}`).toBe(403);

          const oidcRes = await oidcApp.fetch(
            new Request(`https://desk.example.com${path}`, {
              method: 'POST',
              headers: {
                host: 'desk.example.com',
                cookie: tokens.adminCookie,
                origin: 'https://desk.example.com',
                'content-type': 'application/json',
              },
              body: JSON.stringify(hbPayload),
            })
          );
          expect(oidcRes.status, `oidc ${path}`).toBe(403);
        }

        // Private clientsOnly listener accepts collector/run Bearer tokens and rejects CI/read tokens.
        const clientApp = createApp({
          db,
          now: () => now,
          log: () => {},
          mcp: { ...baseMcp, publicUrl: new URL('http://127.0.0.1:8787') },
          clientsOnly: { browserOrigin: 'https://desk.example.com' },
        });
        const privOk = await clientApp.fetch(
          new Request('http://127.0.0.1:8787/api/v1/capabilities/edr.heartbeat', {
            method: 'POST',
            headers: {
              host: '127.0.0.1:8787',
              authorization: tokens.collector,
              'content-type': 'application/json',
            },
            body: JSON.stringify(hbPayload),
          })
        );
        expect(privOk.status).toBe(200);

        const privCiDenied = await clientApp.fetch(
          new Request('http://127.0.0.1:8787/api/v1/capabilities/siem.ingest', {
            method: 'POST',
            headers: {
              host: '127.0.0.1:8787',
              authorization: tokens.ci,
              'content-type': 'application/json',
            },
            body: JSON.stringify(siemPayload),
          })
        );
        expect(privCiDenied.status).toBe(403);
      } finally {
        resetTelemetryRateLimiter();
        await service.stop(500);
      }
    }));
});

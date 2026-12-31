import { untrusted } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  EDR_SENSOR_OFFLINE_AFTER_SECONDS,
  edrCapabilities,
  edrDetectionViewSchema,
  edrEventViewSchema,
  edrHeartbeatOutputSchema,
  edrIngestOutputSchema,
  edrSensorViewSchema,
  ingestEdrEvents,
  pinNamespace,
  recordEdrHeartbeat,
  sanitizeEdrJsonObject,
} from './edr.js';
import { invokeWith } from './invoke.js';
import { NOW, SYSTEM, ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

function toReferenceOutputSchema(schema: z.ZodType) {
  return z.toJSONSchema(schema, {
    io: 'output',
    unrepresentable({ zodSchema }) {
      if (zodSchema instanceof z.ZodDate) return { type: 'string', format: 'date-time' };
      return 'throw';
    },
  });
}

describe('EDR capabilities', () => {
  it('passes reference JSON schema serialization and hygiene rules for all EDR capabilities', () => {
    for (const cap of edrCapabilities) {
      const inputJson = JSON.stringify(z.toJSONSchema(cap.input, { io: 'input' }));
      const outputJson = JSON.stringify(toReferenceOutputSchema(cap.output));
      const combined = `${cap.name}\n${cap.title}\n${cap.description}\n${inputJson}\n${outputJson}`;

      expect(
        /"(?:handler|auditOk|_zod|token_hash|session_hash|examples?)"\s*:/.test(combined)
      ).toBe(false);
      expect(
        /\/(?:Users|home|private|tmp)\/|[A-Za-z]:\\\\|127\.0\.0\.1|localhost/.test(combined)
      ).toBe(false);
      expect(/[\w.-]+@[\w.-]+\.[a-z]+/i.test(combined)).toBe(false);
    }

    expect(edrCapabilities.map((c) => c.name)).toEqual([
      'edr.heartbeat',
      'edr.ingest',
      'edr.sensors_list',
      'edr.detections_list',
      'edr.detection_update',
      'edr.events_search',
    ]);
  });

  it('records sensor heartbeats, lists fleet counts, and wraps untrusted sensor metadata', () =>
    withRuntimeTestDb(async (db) => {
      const runCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000011', ['run']), NOW);
      const readCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000012', ['read']), NOW);

      await expectCode(
        invokeWith(edrCapabilities, readCtx, 'edr.heartbeat', {
          sensor_key: 'prod-node-01',
          producer: 'panoptes_ebpf',
          hostname: 'api-node-01.example.com',
          sensor_version: '1.2.0',
        }),
        'forbidden'
      );

      const hb1 = edrHeartbeatOutputSchema.parse(
        await invokeWith(edrCapabilities, runCtx, 'edr.heartbeat', {
          sensor_key: 'prod-node-01',
          producer: 'panoptes_ebpf',
          hostname: 'api-node-01.example.com',
          os_kernel: '6.8.0-45-generic',
          arch: 'amd64',
          sensor_version: '1.2.0',
          status: 'online',
          ebpf_programs: ['sched_process_exec', 'tcp_v4_connect'],
          events_ingested: 1200,
          events_dropped: 2,
          labels: { cluster: 'northwind-prod', env: 'production' },
        })
      );
      expect(hb1.sensor_key).toBe('prod-node-01');
      expect(hb1.status).toBe('online');

      await invokeWith(edrCapabilities, runCtx, 'edr.heartbeat', {
        sensor_key: 'prod-node-02',
        producer: 'tetragon',
        hostname: 'worker-node-02.example.com',
        arch: 'arm64',
        sensor_version: '1.1.0',
        status: 'degraded',
        events_ingested: 300,
      });

      await invokeWith(edrCapabilities, runCtx, 'edr.heartbeat', {
        sensor_key: 'prod-node-03',
        producer: 'falco',
        hostname: 'batch-node-03.example.com',
        sensor_version: '0.38.0',
        status: 'offline',
        events_ingested: 50,
      });

      const list = z
        .object({
          items: z.array(edrSensorViewSchema),
          online_count: z.int(),
          degraded_count: z.int(),
          offline_count: z.int(),
          total_events_ingested: z.string(),
        })
        .parse(await invokeWith(edrCapabilities, readCtx, 'edr.sensors_list', {}));

      expect(list.online_count).toBe(1);
      expect(list.degraded_count).toBe(1);
      expect(list.offline_count).toBe(1);
      expect(list.total_events_ingested).toBe('1550');
      expect(list.items).toHaveLength(3);

      const first = list.items.find((s) => s.sensor_key === 'prod-node-01');
      expect(first?.hostname).toEqual(untrusted('api-node-01.example.com'));
      expect(first?.os_kernel).toEqual(untrusted('6.8.0-45-generic'));
      expect(first?.events_ingested).toBe('1200');

      const filtered = z
        .object({
          items: z.array(edrSensorViewSchema),
          online_count: z.int(),
          degraded_count: z.int(),
          offline_count: z.int(),
          total_events_ingested: z.string(),
        })
        .parse(
          await invokeWith(edrCapabilities, readCtx, 'edr.sensors_list', {
            producer: 'tetragon',
            status: 'degraded',
          })
        );
      expect(filtered.items).toHaveLength(1);
      expect(filtered.items[0]?.sensor_key).toBe('prod-node-02');
    }));

  it('ingests multi-producer EDR batches, deduplicates, correlates open findings, lists detections, promotes to case, and searches events', () =>
    withRuntimeTestDb(async (db) => {
      const accountId = await insertAccount(db, { role: 'admin' });
      const triageCtx = ctxFor(
        db,
        { kind: 'account', id: accountId, scopes: ['read', 'triage', 'run', 'admin'] },
        NOW
      );
      const readCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000022', ['read']), NOW);

      // Seed a matching open finding for runtime-to-finding correlation via image_digest.
      const imageDigest = 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
      const [asset] = await db<{ id: string }[]>`
        insert into assets (key, name, kind, attrs)
        values (
          'demo-api-service-image',
          'demo/api-service',
          'container_image',
          ${db.json({ image_digest: imageDigest, host: 'api-pod-01.example.com' })}
        )
        returning id`;
      const [finding] = await db<{ id: string }[]>`
        insert into findings (asset_id, fingerprint, source, rule_id, severity, title, status, evidence)
        values (
          ${asset!.id}::uuid,
          'fp-runtime-rce-001',
          'scanner',
          'panoptes_rce_command_injection',
          'high',
          'Command injection in API endpoint',
          'open',
          ${db.json({ image_digest: imageDigest, host: 'api-pod-01.example.com' })}
        )
        returning id`;

      const hb = edrHeartbeatOutputSchema.parse(
        await invokeWith(edrCapabilities, triageCtx, 'edr.heartbeat', {
          sensor_key: 'ebpf-node-01',
          producer: 'panoptes_ebpf',
          hostname: 'api-pod-01.example.com',
          sensor_version: '1.0.0',
        })
      );

      const t1 = new Date(NOW.getTime() - 120_000).toISOString();
      const t2 = new Date(NOW.getTime() - 60_000).toISOString();
      const batchEvents = [
        {
          producer: 'panoptes_ebpf',
          event_kind: 'process_exec',
          host: 'api-pod-01.example.com',
          observed_at: t1,
          severity: 'info',
          pid: 100,
          ppid: 1,
          uid: 1000,
          gid: 1000,
          comm: 'node',
          exe: '/usr/bin/node',
          cmdline: 'node server.js',
          container_id: 'ctr-demo-01',
          image_digest: imageDigest,
        },
        {
          producer: 'panoptes_ebpf',
          event_kind: 'process_exec',
          host: 'api-pod-01.example.com',
          observed_at: t2,
          severity: 'high',
          pid: 205,
          ppid: 100,
          uid: 1000,
          gid: 1000,
          comm: 'sh',
          exe: '/bin/sh',
          cmdline: 'sh -c curl http://169.254.169.254/latest/meta-data/',
          container_id: 'ctr-demo-01',
          image_digest: imageDigest,
        },
        { invalid: 'malformed-record' },
      ];

      const ingestRes = edrIngestOutputSchema.parse(
        await invokeWith(edrCapabilities, triageCtx, 'edr.ingest', {
          sensor_key: 'ebpf-node-01',
          producer: 'panoptes_ebpf',
          events: batchEvents,
        })
      );

      expect(ingestRes.received).toBe(3);
      expect(ingestRes.accepted).toBe(2);
      expect(ingestRes.inserted).toBe(2);
      expect(ingestRes.duplicates).toBe(0);
      expect(ingestRes.rejected).toBe(1);
      expect(ingestRes.detections_upserted).toBeGreaterThanOrEqual(1);
      expect(ingestRes.runtime_finding_links).toBeGreaterThanOrEqual(1);

      // Re-ingesting the exact same batch deduplicates cleanly in PostgreSQL.
      const dupRes = edrIngestOutputSchema.parse(
        await invokeWith(edrCapabilities, triageCtx, 'edr.ingest', {
          sensor_key: 'ebpf-node-01',
          producer: 'panoptes_ebpf',
          events: batchEvents.slice(0, 2),
        })
      );
      expect(dupRes.inserted).toBe(0);
      expect(dupRes.duplicates).toBe(2);

      // Verify edr.detections_list returns structured untrusted process_chain and linked_finding_id.
      const detections = z
        .object({
          items: z.array(edrDetectionViewSchema),
          open_count: z.int(),
          critical_high_count: z.int(),
          runtime_linked_count: z.int(),
        })
        .parse(await invokeWith(edrCapabilities, readCtx, 'edr.detections_list', {}));

      expect(detections.open_count).toBeGreaterThanOrEqual(1);
      expect(detections.critical_high_count).toBeGreaterThanOrEqual(1);
      expect(detections.runtime_linked_count).toBeGreaterThanOrEqual(1);

      const webShellDet = detections.items.find((d) => d.rule_id === 'edr:web_or_db_spawns_shell');
      expect(webShellDet).toBeDefined();
      expect(webShellDet?.sensor_id).toBe(hb.sensor_id);
      expect(webShellDet?.linked_finding_id).toBe(finding!.id);
      expect(webShellDet?.hostname).toEqual(untrusted('api-pod-01.example.com'));
      expect(webShellDet?.process_chain.length).toBeGreaterThanOrEqual(2);
      expect(webShellDet?.process_chain[0]?.comm).toEqual(untrusted('node'));
      expect(webShellDet?.process_chain[1]?.comm).toEqual(untrusted('sh'));

      // Read-only actor cannot update detections.
      await expectCode(
        invokeWith(edrCapabilities, readCtx, 'edr.detection_update', {
          id: webShellDet!.id,
          status: 'investigating',
        }),
        'forbidden'
      );

      // Triage actor promotes detection to a tracked Panoptes case.
      const promoted = z
        .object({
          id: z.guid(),
          status: z.string(),
          case_id: z.guid().nullable(),
        })
        .parse(
          await invokeWith(edrCapabilities, triageCtx, 'edr.detection_update', {
            id: webShellDet!.id,
            status: 'investigating',
            promote_to_case: true,
          })
        );
      expect(promoted.status).toBe('investigating');
      expect(promoted.case_id).not.toBeNull();

      // Promoting again reuses the existing case_id idempotently.
      const rePromoted = z
        .object({
          id: z.guid(),
          status: z.string(),
          case_id: z.guid().nullable(),
        })
        .parse(
          await invokeWith(edrCapabilities, triageCtx, 'edr.detection_update', {
            id: webShellDet!.id,
            status: 'mitigated',
            promote_to_case: true,
          })
        );
      expect(rePromoted.case_id).toBe(promoted.case_id);
      expect(rePromoted.status).toBe('mitigated');

      // Verify partition-pruned edr.events_search returns untrusted telemetry rows.
      const eventsRes = z.object({ items: z.array(edrEventViewSchema) }).parse(
        await invokeWith(edrCapabilities, readCtx, 'edr.events_search', {
          hostname: 'api-pod-01.example.com',
          event_kind: 'process_exec',
          limit: 10,
        })
      );
      expect(eventsRes.items).toHaveLength(2);
      expect(eventsRes.items[0]?.comm).toEqual(untrusted('sh'));

      // Invalid time ordering fails with invalid_input.
      await expectCode(
        invokeWith(edrCapabilities, ctxFor(db, SYSTEM, NOW), 'edr.events_search', {
          since: NOW.toISOString(),
          until: new Date(NOW.getTime() - 60_000).toISOString(),
        }),
        'invalid_input'
      );
    }));

  it('supports bpf_load, io_uring_setup, and userfaultfd kernel event kinds in edr.ingest and edr.events_search', () =>
    withRuntimeTestDb(async (db) => {
      const runCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000025', ['run']), NOW);
      const readCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000026', ['read']), NOW);

      const kernelEvents = [
        {
          producer: 'panoptes_ebpf',
          event_kind: 'bpf_load',
          host: 'kernel-node-01.example.com',
          observed_at: new Date(NOW.getTime() - 90_000).toISOString(),
          severity: 'high',
          pid: 3101,
          ppid: 1,
          uid: 0,
          gid: 0,
          comm: 'loader',
          exe: '/tmp/loader',
          syscall: 'bpf',
          container_id: 'ctr-k8s-escape-01',
        },
        {
          producer: 'panoptes_ebpf',
          event_kind: 'io_uring_setup',
          host: 'kernel-node-01.example.com',
          observed_at: new Date(NOW.getTime() - 60_000).toISOString(),
          severity: 'high',
          pid: 3102,
          ppid: 3101,
          uid: 0,
          gid: 0,
          comm: 'ring_worker',
          exe: '/tmp/ring_worker',
          syscall: 'io_uring_setup',
          container_id: 'ctr-k8s-escape-01',
        },
        {
          producer: 'panoptes_ebpf',
          event_kind: 'userfaultfd',
          host: 'kernel-node-01.example.com',
          observed_at: new Date(NOW.getTime() - 30_000).toISOString(),
          severity: 'high',
          pid: 3103,
          ppid: 3101,
          uid: 1000,
          gid: 1000,
          comm: 'uffd_race',
          exe: '/tmp/uffd_race',
          syscall: 'userfaultfd',
          container_id: 'ctr-k8s-escape-01',
        },
      ];

      const ingestRes = edrIngestOutputSchema.parse(
        await invokeWith(edrCapabilities, runCtx, 'edr.ingest', {
          producer: 'panoptes_ebpf',
          events: kernelEvents,
        })
      );
      expect(ingestRes.accepted).toBe(3);
      expect(ingestRes.inserted).toBe(3);
      expect(ingestRes.detections_upserted).toBeGreaterThanOrEqual(1);

      for (const kind of ['bpf_load', 'io_uring_setup', 'userfaultfd'] as const) {
        const res = z.object({ items: z.array(edrEventViewSchema) }).parse(
          await invokeWith(edrCapabilities, readCtx, 'edr.events_search', {
            hostname: 'kernel-node-01.example.com',
            event_kind: kind,
          })
        );
        expect(res.items).toHaveLength(1);
        expect(res.items[0]?.event_kind).toBe(kind);
      }
    }));

  it('strips __proto__, constructor, and prototype keys in sanitizeEdrJsonObject without prototype pollution', () => {
    const hostile = JSON.parse(
      '{"__proto__":{"polluted":true},"constructor":{"bad":1},"prototype":{"bad":2},"__pro\\u0000to__":{"Sneaky":1},"nested":{"__proto__":{"deep":true},"ok":"yes"},"safe":"value"}'
    ) as Record<string, unknown>;
    const cleaned = sanitizeEdrJsonObject(hostile);
    expect(Object.getPrototypeOf(cleaned)).toBe(Object.prototype);
    expect(Object.keys(cleaned)).toEqual(['nested', 'safe']);
    expect(cleaned.safe).toBe('value');
    expect(Object.keys(cleaned.nested as Record<string, unknown>)).toEqual(['ok']);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(({} as Record<string, unknown>).deep).toBeUndefined();
  });

  it('preserves sensor-key uniqueness with deterministic SHA-256 suffix when collector prefix exceeds maxLen', () =>
    withRuntimeTestDb(async (db) => {
      const longKeyA = 's'.repeat(199) + 'a';
      const longKeyB = 's'.repeat(199) + 'b';
      expect(longKeyA).toHaveLength(200);
      expect(longKeyB).toHaveLength(200);

      const pinnedA = pinNamespace('collector-northwind', longKeyA, 200);
      const pinnedB = pinNamespace('collector-northwind', longKeyB, 200);
      expect(pinnedA.length).toBeLessThanOrEqual(200);
      expect(pinnedB.length).toBeLessThanOrEqual(200);
      expect(pinnedA).not.toBe(pinnedB);
      expect(pinnedA.startsWith('collector-northwind:')).toBe(true);
      expect(pinnedB.startsWith('collector-northwind:')).toBe(true);
      expect(pinnedA).toBe(pinNamespace('collector-northwind', longKeyA, 200));

      const hbA = await db.begin((tx) =>
        recordEdrHeartbeat(
          tx,
          {
            sensor_key: longKeyA,
            producer: 'panoptes_ebpf',
            hostname: 'long-a.example.com',
            sensor_version: '1.2.0',
            status: 'online',
            ebpf_programs: [],
            events_ingested: 0,
            events_dropped: 0,
            labels: {},
          },
          NOW,
          { pinCollector: 'collector-northwind' }
        )
      );
      const hbB = await db.begin((tx) =>
        recordEdrHeartbeat(
          tx,
          {
            sensor_key: longKeyB,
            producer: 'panoptes_ebpf',
            hostname: 'long-b.example.com',
            sensor_version: '1.2.0',
            status: 'online',
            ebpf_programs: [],
            events_ingested: 0,
            events_dropped: 0,
            labels: {},
          },
          NOW,
          { pinCollector: 'collector-northwind' }
        )
      );
      expect(hbA.sensor_id).not.toBe(hbB.sensor_id);
      expect(hbA.sensor_key).toBe(pinnedA);
      expect(hbB.sensor_key).toBe(pinnedB);
    }));

  it('isolates EDR detections across distinct collector scopes (CWE-863) so collector A cannot overwrite collector B', () =>
    withRuntimeTestDb(async (db) => {
      const readCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000051', ['read']), NOW);
      const hbA = await db.begin((tx) =>
        recordEdrHeartbeat(
          tx,
          {
            sensor_key: 'edge-01',
            producer: 'panoptes_ebpf',
            hostname: 'shared-host.example.com',
            sensor_version: '1.2.0',
            status: 'online',
            ebpf_programs: [],
            events_ingested: 0,
            events_dropped: 0,
            labels: {},
          },
          NOW,
          { pinCollector: 'collector-alpha' }
        )
      );
      const hbB = await db.begin((tx) =>
        recordEdrHeartbeat(
          tx,
          {
            sensor_key: 'edge-01',
            producer: 'panoptes_ebpf',
            hostname: 'shared-host.example.com',
            sensor_version: '1.2.0',
            status: 'online',
            ebpf_programs: [],
            events_ingested: 0,
            events_dropped: 0,
            labels: {},
          },
          NOW,
          { pinCollector: 'collector-beta' }
        )
      );

      const baseEvents = (offsetMs: number) => [
        {
          producer: 'panoptes_ebpf',
          event_kind: 'file_access',
          host: 'shared-host.example.com',
          observed_at: new Date(NOW.getTime() - offsetMs).toISOString(),
          severity: 'high',
          pid: 4001,
          ppid: 1,
          uid: 1000,
          gid: 1000,
          comm: 'curl',
          target_path: '/var/run/docker.sock',
          container_id: 'ctr-shared-1',
        },
      ];

      await db.begin((tx) =>
        ingestEdrEvents(
          tx,
          { sensor_key: 'edge-01', producer: 'panoptes_ebpf', events: baseEvents(60_000) },
          NOW,
          { pinCollector: 'collector-alpha' }
        )
      );
      await db.begin((tx) =>
        ingestEdrEvents(
          tx,
          { sensor_key: 'edge-01', producer: 'panoptes_ebpf', events: baseEvents(30_000) },
          NOW,
          { pinCollector: 'collector-beta' }
        )
      );

      const dets = z
        .object({
          items: z.array(edrDetectionViewSchema),
          open_count: z.int(),
          critical_high_count: z.int(),
          runtime_linked_count: z.int(),
        })
        .parse(await invokeWith(edrCapabilities, readCtx, 'edr.detections_list', {}));

      const sockDets = dets.items.filter((d) => d.rule_id === 'edr:docker_socket_access');
      expect(sockDets).toHaveLength(2);
      const detA = sockDets.find((d) => d.sensor_id === hbA.sensor_id);
      const detB = sockDets.find((d) => d.sensor_id === hbB.sensor_id);
      expect(detA).toBeDefined();
      expect(detB).toBeDefined();
      expect(detA?.fingerprint).not.toBe(detB?.fingerprint);
      expect(detA?.event_count).toBe(1);
      expect(detB?.event_count).toBe(1);

      // Re-ingesting a second distinct event from collector-alpha updates ONLY collector-alpha's detection.
      await db.begin((tx) =>
        ingestEdrEvents(
          tx,
          { sensor_key: 'edge-01', producer: 'panoptes_ebpf', events: baseEvents(10_000) },
          NOW,
          { pinCollector: 'collector-alpha' }
        )
      );
      const after = z
        .object({
          items: z.array(edrDetectionViewSchema),
          open_count: z.int(),
          critical_high_count: z.int(),
          runtime_linked_count: z.int(),
        })
        .parse(await invokeWith(edrCapabilities, readCtx, 'edr.detections_list', {}));
      const detAAfter = after.items.find((d) => d.sensor_id === hbA.sensor_id);
      const detBAfter = after.items.find((d) => d.sensor_id === hbB.sensor_id);
      expect(detAAfter?.event_count).toBe(2);
      expect(detBAfter?.event_count).toBe(1);
    }));

  it('reconstructs process lineage across split EDR ingest batches and excludes replayed events from detection counts', () =>
    withRuntimeTestDb(async (db) => {
      const runCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000052', ['run']), NOW);
      const readCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000053', ['read']), NOW);

      await invokeWith(edrCapabilities, runCtx, 'edr.heartbeat', {
        sensor_key: 'split-lineage-node',
        producer: 'panoptes_ebpf',
        hostname: 'split-api.example.com',
        sensor_version: '1.2.0',
      });

      const batch1Event = {
        producer: 'panoptes_ebpf',
        event_kind: 'process_exec',
        host: 'split-api.example.com',
        observed_at: new Date(NOW.getTime() - 120_000).toISOString(),
        severity: 'info',
        pid: 7100,
        ppid: 1,
        uid: 1000,
        gid: 1000,
        comm: 'node',
        exe: '/usr/bin/node',
        cmdline: 'node dist/server.js',
        container_id: 'ctr-split-01',
      };
      const res1 = edrIngestOutputSchema.parse(
        await invokeWith(edrCapabilities, runCtx, 'edr.ingest', {
          sensor_key: 'split-lineage-node',
          producer: 'panoptes_ebpf',
          events: [batch1Event],
        })
      );
      expect(res1.inserted).toBe(1);
      expect(res1.detections_upserted).toBe(0);

      // Batch 2 arrives separately with ONLY the child sh event referencing ppid=7100.
      const batch2Event = {
        producer: 'panoptes_ebpf',
        event_kind: 'process_exec',
        host: 'split-api.example.com',
        observed_at: new Date(NOW.getTime() - 60_000).toISOString(),
        severity: 'high',
        pid: 7105,
        ppid: 7100,
        uid: 1000,
        gid: 1000,
        comm: 'sh',
        exe: '/bin/sh',
        cmdline: 'sh -c id',
        container_id: 'ctr-split-01',
      };
      const res2 = edrIngestOutputSchema.parse(
        await invokeWith(edrCapabilities, runCtx, 'edr.ingest', {
          sensor_key: 'split-lineage-node',
          producer: 'panoptes_ebpf',
          events: [batch2Event],
        })
      );
      expect(res2.inserted).toBe(1);
      expect(res2.detections_upserted).toBe(1);

      const listed = z
        .object({
          items: z.array(edrDetectionViewSchema),
          open_count: z.int(),
          critical_high_count: z.int(),
          runtime_linked_count: z.int(),
        })
        .parse(await invokeWith(edrCapabilities, readCtx, 'edr.detections_list', {}));
      const shellDet = listed.items.find((d) => d.rule_id === 'edr:web_or_db_spawns_shell');
      expect(shellDet).toBeDefined();
      expect(shellDet?.event_count).toBe(1);
      expect(shellDet?.process_chain.map((step) => step.comm)).toEqual([
        untrusted('node'),
        untrusted('sh'),
      ]);

      // Replaying batch 2 reports duplicate=1, detections_upserted=0, and does NOT increment event_count.
      const replayRes = edrIngestOutputSchema.parse(
        await invokeWith(edrCapabilities, runCtx, 'edr.ingest', {
          sensor_key: 'split-lineage-node',
          producer: 'panoptes_ebpf',
          events: [batch2Event],
        })
      );
      expect(replayRes.inserted).toBe(0);
      expect(replayRes.duplicates).toBe(1);
      expect(replayRes.detections_upserted).toBe(0);

      const afterReplay = z
        .object({
          items: z.array(edrDetectionViewSchema),
          open_count: z.int(),
          critical_high_count: z.int(),
          runtime_linked_count: z.int(),
        })
        .parse(await invokeWith(edrCapabilities, readCtx, 'edr.detections_list', {}));
      const shellDetAfter = afterReplay.items.find(
        (d) => d.rule_id === 'edr:web_or_db_spawns_shell'
      );
      expect(shellDetAfter?.event_count).toBe(1);
    }));

  describe('returning activity after triage', () => {
    const TRIAGED_AT = NOW;
    const at = (minutes: number) => new Date(TRIAGED_AT.getTime() + minutes * 60_000);

    // The same detection is high on its own and critical once a web process started the reader.
    const shadowRead = (observedAt: Date, parent: 'none' | 'web' = 'none') => [
      ...(parent === 'web'
        ? [
            {
              event_kind: 'process_exec',
              host: 'return-api.example.com',
              observed_at: new Date(observedAt.getTime() - 1_000).toISOString(),
              pid: 8100,
              ppid: 1,
              comm: 'nginx',
              exe: '/usr/sbin/nginx',
            },
          ]
        : []),
      {
        event_kind: 'file_access',
        host: 'return-api.example.com',
        observed_at: observedAt.toISOString(),
        pid: 8105,
        ppid: parent === 'web' ? 8100 : 1,
        comm: 'cat',
        exe: '/usr/bin/cat',
        target_path: '/etc/shadow',
      },
    ];

    const ingest = (db: Sql, now: Date, events: readonly unknown[]) =>
      invokeWith(
        edrCapabilities,
        ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000061', ['run']), now),
        'edr.ingest',
        { producer: 'panoptes_ebpf', events }
      );

    const readDetection = async (db: Sql) => {
      const rows = await db<
        {
          id: string;
          status: string;
          severity: string;
          event_count: number;
          case_id: string | null;
        }[]
      >`
        select id, status, severity, event_count, case_id
        from public.edr_detections
        where rule_id = 'edr:credential_file_access'`;
      expect(rows).toHaveLength(1);
      return rows[0]!;
    };

    const seedTriaged = async (db: Sql, status: string, promote = false) => {
      await ingest(db, at(-30), shadowRead(at(-30)));
      const seeded = await readDetection(db);
      expect(seeded).toMatchObject({ status: 'open', severity: 'high' });
      const reviewer = await insertAccount(db);
      await invokeWith(
        edrCapabilities,
        ctxFor(db, tokenActor(reviewer, ['triage']), TRIAGED_AT),
        'edr.detection_update',
        { id: seeded.id, status, ...(promote ? { promote_to_case: true } : {}) }
      );
      return readDetection(db);
    };

    it.each(['resolved', 'mitigated'])(
      'reopens a %s detection when the activity happens again, and keeps its case',
      (status) =>
        withRuntimeTestDb(async (db) => {
          const triaged = await seedTriaged(db, status, true);
          expect(triaged.status).toBe(status);
          expect(triaged.case_id).not.toBeNull();

          await ingest(db, at(10), shadowRead(at(10)));

          expect(await readDetection(db)).toEqual({
            ...triaged,
            status: 'open',
            event_count: triaged.event_count + 1,
          });
        })
    );

    it.each(['resolved', 'mitigated'])(
      'keeps a %s detection closed for replayed events and for events from before the decision',
      (status) =>
        withRuntimeTestDb(async (db) => {
          await seedTriaged(db, status);

          // A replay, then a late delivery that is newer than anything stored but older than the
          // decision, such as a sensor buffer flushed just after the process was stopped.
          await ingest(db, at(10), shadowRead(at(-30)));
          await ingest(db, at(10), shadowRead(at(-1)));

          expect(await readDetection(db)).toMatchObject({ status, event_count: 2 });
        })
    );

    it('still reopens when an earlier event carried a clock far in the future', () =>
      withRuntimeTestDb(async (db) => {
        await ingest(db, at(-40), shadowRead(at(60 * 24 * 30)));
        await seedTriaged(db, 'resolved');

        await ingest(db, at(10), shadowRead(at(10)));

        expect(await readDetection(db)).toMatchObject({ status: 'open' });
      }));

    it('reopens a false positive only when new activity is more severe than what was reviewed', () =>
      withRuntimeTestDb(async (db) => {
        await seedTriaged(db, 'false_positive');

        await ingest(db, at(10), shadowRead(at(10)));
        expect(await readDetection(db)).toMatchObject({
          status: 'false_positive',
          severity: 'high',
        });

        await ingest(db, at(20), shadowRead(at(20), 'web'));
        expect(await readDetection(db)).toMatchObject({ status: 'open', severity: 'critical' });
      }));

    it('does not let a late older event use up the severity rise on a false positive', () =>
      withRuntimeTestDb(async (db) => {
        await seedTriaged(db, 'false_positive');

        await ingest(db, at(10), shadowRead(at(-5), 'web'));
        expect(await readDetection(db)).toMatchObject({
          status: 'false_positive',
          severity: 'critical',
        });

        await ingest(db, at(20), shadowRead(at(20), 'web'));
        expect(await readDetection(db)).toMatchObject({ status: 'open', severity: 'critical' });
      }));

    it('leaves a detection under investigation alone', () =>
      withRuntimeTestDb(async (db) => {
        await seedTriaged(db, 'investigating');
        await ingest(db, at(10), shadowRead(at(10), 'web'));
        expect(await readDetection(db)).toMatchObject({
          status: 'investigating',
          severity: 'critical',
        });
      }));

    it('reopens a detection that was resolved before the decision time was recorded', () =>
      withRuntimeTestDb(async (db, owner) => {
        await seedTriaged(db, 'resolved');
        await owner`update public.edr_detections set triaged_at = null, triaged_severity = null`;

        await ingest(db, at(5), shadowRead(at(-1)));
        expect(await readDetection(db)).toMatchObject({ status: 'resolved' });

        await ingest(db, at(10), shadowRead(at(10)));
        expect(await readDetection(db)).toMatchObject({ status: 'open' });
      }));
  });

  it('treats sensors with stale heartbeats as offline consistently across rows, filters, and fleet totals', () =>
    withRuntimeTestDb(async (db) => {
      const staleTime = new Date(NOW.getTime() - (EDR_SENSOR_OFFLINE_AFTER_SECONDS + 30) * 1000);
      const staleCtx = ctxFor(
        db,
        tokenActor('00000000-0000-4000-8000-000000000054', ['run']),
        staleTime
      );
      const freshCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000055', ['run']), NOW);
      const readCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000056', ['read']), NOW);

      // Stale online & stale degraded sensors (last_heartbeat_at older than 180s) -> effective offline.
      await invokeWith(edrCapabilities, staleCtx, 'edr.heartbeat', {
        sensor_key: 'stale-online-node',
        producer: 'panoptes_ebpf',
        hostname: 'stale-online.example.com',
        sensor_version: '1.2.0',
        status: 'online',
      });
      await invokeWith(edrCapabilities, staleCtx, 'edr.heartbeat', {
        sensor_key: 'stale-degraded-node',
        producer: 'tetragon',
        hostname: 'stale-degraded.example.com',
        sensor_version: '1.2.0',
        status: 'degraded',
      });
      // Stale retired sensor stays retired (never reclassified as offline).
      await invokeWith(edrCapabilities, staleCtx, 'edr.heartbeat', {
        sensor_key: 'stale-retired-node',
        producer: 'falco',
        hostname: 'stale-retired.example.com',
        sensor_version: '1.2.0',
        status: 'retired',
      });
      // Fresh online sensor stays online.
      await invokeWith(edrCapabilities, freshCtx, 'edr.heartbeat', {
        sensor_key: 'fresh-online-node',
        producer: 'panoptes_ebpf',
        hostname: 'fresh-online.example.com',
        sensor_version: '1.2.0',
        status: 'online',
      });

      const listSchema = z.object({
        items: z.array(edrSensorViewSchema),
        online_count: z.int(),
        degraded_count: z.int(),
        offline_count: z.int(),
        total_events_ingested: z.string(),
      });

      const all = listSchema.parse(
        await invokeWith(edrCapabilities, readCtx, 'edr.sensors_list', {})
      );
      expect(all.online_count).toBe(1);
      expect(all.degraded_count).toBe(0);
      expect(all.offline_count).toBe(2);
      expect(all.items.find((s) => s.sensor_key === 'stale-online-node')?.status).toBe('offline');
      expect(all.items.find((s) => s.sensor_key === 'stale-degraded-node')?.status).toBe('offline');
      expect(all.items.find((s) => s.sensor_key === 'stale-retired-node')?.status).toBe('retired');
      expect(all.items.find((s) => s.sensor_key === 'fresh-online-node')?.status).toBe('online');

      const offlineOnly = listSchema.parse(
        await invokeWith(edrCapabilities, readCtx, 'edr.sensors_list', { status: 'offline' })
      );
      expect(offlineOnly.items.map((s) => s.sensor_key).sort()).toEqual([
        'stale-degraded-node',
        'stale-online-node',
      ]);
      expect(offlineOnly.offline_count).toBe(2);

      const onlineOnly = listSchema.parse(
        await invokeWith(edrCapabilities, readCtx, 'edr.sensors_list', { status: 'online' })
      );
      expect(onlineOnly.items.map((s) => s.sensor_key)).toEqual(['fresh-online-node']);

      const degradedOnly = listSchema.parse(
        await invokeWith(edrCapabilities, readCtx, 'edr.sensors_list', { status: 'degraded' })
      );
      expect(degradedOnly.items).toEqual([]);
    }));
});

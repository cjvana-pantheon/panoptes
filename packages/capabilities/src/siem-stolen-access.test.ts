import { siemAddressExclusion, BUILTIN_SIEM_RULES } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { runBehavioralAnalysis } from './behavior.js';
import { invokeWith } from './invoke.js';
import { siemCapabilities, siemIngestOutputSchema } from './siem.js';
import { NOW, ctxFor, insertAccount, tokenActor } from './test-support.js';

type Db = Parameters<typeof ctxFor>[0];
const SWEEP = 'siem:internal_port_sweep';
const at = (secondsAgo: number) => new Date(NOW.getTime() - secondsAgo * 1000).toISOString();
const flow = (to: number, secondsAgo: number, over: Record<string, unknown> = {}) => ({
  logName: 'projects/northwind-ledger/logs/compute.googleapis.com%2Fvpc_flows',
  timestamp: at(secondsAgo),
  jsonPayload: {
    connection: {
      src_ip: '10.0.0.4',
      dest_ip: `10.0.1.${to}`,
      src_port: 45_000,
      dest_port: 9100,
      protocol: 6,
    },
    bytes_sent: '900',
    start_time: at(secondsAgo),
    ...over,
  },
});
const some = <T>(from: number, to: number, make: (i: number) => T) =>
  Array.from({ length: to - from }, (_, i) => make(from + i));
const ingest = async (db: Db, records: unknown[], format = 'auto') =>
  siemIngestOutputSchema.parse(
    await invokeWith(
      siemCapabilities,
      ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000081', ['run']), NOW),
      'siem.ingest',
      { format, source_name: 'demo-logs', records }
    )
  );

describe('rules for stolen access, from ingest to case', () => {
  it('joins a sweep that arrives in two batches and opens one case', () =>
    withRuntimeTestDb(async (db) => {
      const first = await ingest(
        db,
        some(0, 12, (i) => flow(i, 300 - i))
      );
      expect(first).toMatchObject({ inserted: 12, rejected: 0, rule_hits: 0 });
      const second = some(12, 24, (i) => flow(i, 100 - i));
      expect(await ingest(db, second)).toMatchObject({ inserted: 12, rule_hits: 1 });
      expect(await ingest(db, second)).toMatchObject({ inserted: 0, rule_hits: 0 });
      expect(
        await db`select c.severity, c.evidence->0->>'rule_key' as rule_key from public.cases c`
      ).toEqual([{ severity: 'high', rule_key: SWEEP }]);
      expect(
        await db`
          select source_type, source_name, event_count::int as n from public.siem_rollups_hourly`
      ).toEqual([{ source_type: 'network_flow', source_name: 'demo-logs', n: 24 }]);
    }));

  it('still sees a sweep and a download that busy traffic falls in the middle of', () =>
    withRuntimeTestDb(async (db) => {
      const from = (
        src: string,
        to: string,
        secondsAgo: number,
        ports: [number, number],
        bytes: number
      ) =>
        flow(1, secondsAgo, {
          connection: {
            src_ip: src,
            dest_ip: to,
            src_port: ports[0],
            dest_port: ports[1],
            protocol: 6,
          },
          bytes_sent: String(bytes),
        });
      const reply = (i: number, secondsAgo: number, bytes: number) =>
        from(`10.0.3.${i}`, '203.0.113.9', secondsAgo, [11_500 + i, 45_000], bytes);
      const early = [
        ...some(0, 12, (i) => flow(i, 300)),
        ...some(0, 6, (i) => reply(i, 300, 50_000)),
      ];
      expect((await ingest(db, early)).rule_hits).toBe(0);
      const busy = some(0, 5100, (i) =>
        i % 2
          ? from('10.0.0.4', '10.0.9.9', 200, [40_000 + (i % 5000), 22], i)
          : reply(1, 200, 100 + i / 2)
      );
      for (let i = 0; i < 2; i += 1) {
        for (const record of busy) record.jsonPayload.start_time = at(200 - i);
        expect(await ingest(db, busy)).toMatchObject({ inserted: 5100, rule_hits: 0 });
      }
      const late = [
        ...some(12, 24, (i) => flow(i, 60)),
        ...some(6, 12, (i) => reply(i, 60, 50_000)),
      ];
      expect((await ingest(db, late)).rule_hits).toBe(2);
      expect(
        await db`
          select rule_key from public.siem_correlation_rules where hits_24h > 0 order by rule_key`
      ).toEqual([{ rule_key: SWEEP }, { rule_key: 'siem:outside_client_reads_many_ports' }]);
    }));

  it('accepts new flows next to a stored number that no float can hold', () =>
    withRuntimeTestDb(async (db) => {
      await ingest(db, [flow(1, 120)]);
      await db`
        insert into public.siem_events (
          observed_at, source_type, source_name, category, action, outcome, src_ip, dest_ip, tags,
          attrs, raw_digest
        )
        select observed_at, source_type, source_name, category, action, outcome, '203.0.113.9',
               dest_ip, array['network_flow', 'flow_from_outside'],
               '{"bytes_to_client": 1e400, "dest_port": 5432, "protocol": "tcp"}', ${'e'.repeat(64)}
        from public.siem_events`;
      const reply = flow(1, 60, {
        connection: {
          src_ip: '10.0.3.1',
          dest_ip: '203.0.113.9',
          src_port: 5432,
          dest_port: 45_000,
          protocol: 6,
        },
        bytes_sent: '50000',
      });
      expect(await ingest(db, [reply])).toMatchObject({ inserted: 1, rule_hits: 0 });
    }));

  it('leaves out an address that an administrator excluded, and nobody else', () =>
    withRuntimeTestDb(async (db) => {
      const id = await insertAccount(db, { role: 'admin' });
      const admin = ctxFor(
        db,
        { kind: 'account', id, scopes: ['read', 'triage', 'run', 'admin'] },
        NOW
      );
      const rule = BUILTIN_SIEM_RULES.find((r) => r.rule_key === SWEEP)!;
      const { builtin: _builtin, ...saved } = rule;
      void _builtin;
      await invokeWith(siemCapabilities, admin, 'siem.rule_save', {
        ...saved,
        definition: { ...rule.definition, except: [siemAddressExclusion('10.0.0.4')] },
      });
      expect(
        (
          await ingest(
            db,
            some(0, 30, (i) => flow(i, 300 - i))
          )
        ).rule_hits
      ).toBe(0);
      const other = some(0, 30, (i) => {
        const record = flow(i, 300 - i);
        record.jsonPayload.connection.src_ip = '10.0.0.40';
        return record;
      });
      expect((await ingest(db, other)).rule_hits).toBe(1);
    }));

  it('joins wrong passwords and a console sign-in of an AWS user from different batches', () =>
    withRuntimeTestDb(async (db) => {
      const login = (secondsAgo: number, success: boolean, account = '000000000000') => ({
        eventTime: at(secondsAgo),
        eventSource: 'signin.amazonaws.com',
        eventName: 'ConsoleLogin',
        awsRegion: 'us-east-1',
        sourceIPAddress: '203.0.113.9',
        userIdentity: {
          type: 'IAMUser',
          accountId: account,
          userName: 'alice',
          ...(success ? { arn: `arn:aws:iam::${account}:user/engineering/alice` } : {}),
        },
        responseElements: { ConsoleLogin: success ? 'Success' : 'Failure' },
      });
      const failures = some(0, 12, (i) => login(900 - i, false));
      expect(await ingest(db, failures)).toMatchObject({ inserted: 12, rule_hits: 0 });
      const other = login(120, true, '111111111111');
      expect(await ingest(db, [other])).toMatchObject({ inserted: 1, rule_hits: 0 });
      expect(await ingest(db, [login(60, true)])).toMatchObject({ inserted: 1, rule_hits: 1 });
      expect(await db`select evidence->0->>'rule_key' as rule from public.cases`).toEqual([
        { rule: 'siem:aws_sign_in_after_guessing' },
      ]);
      expect(await db`select distinct actor from public.siem_events order by actor`).toEqual([
        { actor: 'alice' },
        { actor: 'arn:aws:iam::000000000000:user/engineering/alice' },
        { actor: 'arn:aws:iam::111111111111:user/engineering/alice' },
      ]);
    }));

  it('joins two certificate logins from different batches', () =>
    withRuntimeTestDb(async (db) => {
      const login = (ip: string, secondsAgo: number) => ({
        time: at(secondsAgo),
        type: 'response',
        request: {
          operation: 'update',
          path: 'auth/cert/login',
          mount_type: 'cert',
          remote_address: ip,
        },
        response: {
          auth: { display_name: 'cert-web', metadata: { common_name: 'web-1.example.com' } },
        },
      });
      expect((await ingest(db, [login('10.0.0.4', 5000)])).rule_hits).toBe(0);
      expect((await ingest(db, [login('10.0.0.4', 4000)])).rule_hits).toBe(0);
      expect((await ingest(db, [login('203.0.113.9', 60)])).rule_hits).toBe(1);
      expect(await db`select evidence->0->>'rule_key' as rule from public.cases`).toEqual([
        { rule: 'siem:vault_certificate_two_addresses' },
      ]);
    }));

  it('keeps attack stories and behavior analysis working under a flood of refused connections', () =>
    withRuntimeTestDb(async (db) => {
      const web = (secondsAgo: number, status: number, action: string) => ({
        RayID: `ray-${secondsAgo}`,
        EdgeStartTimestamp: at(secondsAgo),
        ClientIP: '203.0.113.144',
        ClientRequestHost: 'api.example.com',
        ClientRequestMethod: 'GET',
        ClientRequestURI: '/export',
        ClientRequestUser: 'user:alice',
        EdgeResponseStatus: status,
        FirewallMatchesActions: [action],
        FirewallMatchesRuleIDs: ['waf-rce-001'],
      });
      await ingest(db, [web(3000, 403, 'block'), web(2900, 200, 'allow')], 'waf_http');
      await db`
        insert into public.edr_detections (
          fingerprint, rule_id, hostname, severity, status, title, summary, mitre_techniques,
          process_chain, runtime_evidence, event_count, first_seen_at, last_seen_at
        ) values (
          ${'e'.repeat(64)}, 'edr:web_or_db_spawns_shell', 'api.example.com', 'critical', 'open',
          'Service spawned a shell', 'Demo.', array['T1059.004']::text[], '[]'::jsonb,
          ${db.json({ event_kind: 'process_exec', comm: 'sh', pid: 2, ppid: 1, uid: 1000 })}, 1,
          ${at(2800)}, ${at(2800)}
        )`;
      for (let i = 0; i < 4; i += 1)
        await db`
          insert into public.events (
            source, actor_kind, actor_id, at, action, outcome, ip, country, user_agent, ingest_key
          ) values (
            'demo-web', 'user', 'alice', ${at(3000 + i)}, 'read', 'success', '203.0.113.144', 'US',
            'Demo/1.0', ${`demo-${i}`}
          )`;
      for (let batch = 0; batch < 2; batch += 1) {
        const refused = some(0, 6000, (i) => {
          const record = flow(1, 1000 - (i % 900), { disposition: 'DROPPED' });
          record.jsonPayload.connection.src_ip = `198.51.100.${batch * 100 + (i % 97)}`;
          record.jsonPayload.connection.src_port = 1024 + i;
          return record;
        });
        expect((await ingest(db, refused)).inserted).toBe(6000);
      }

      const { stories } = z
        .object({ stories: z.array(z.object({ layers: z.array(z.string()) })) })
        .parse(
          await invokeWith(
            siemCapabilities,
            ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000082', ['read']), NOW),
            'siem.attack_stories',
            { hours: 24 }
          )
        );
      expect(
        stories.some((s) => s.layers.includes('waf_siem') && s.layers.includes('ebpf_edr'))
      ).toBe(true);
      const analysis = await runBehavioralAnalysis(
        { db, now: () => NOW },
        { window: '24h', source: 'demo-web' }
      );
      expect(analysis.cross_layer_enriched).toBe(1);
    }));
});

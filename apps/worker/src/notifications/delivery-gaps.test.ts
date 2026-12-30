import { randomBytes } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import {
  MODEL_KEY_ENCRYPTION_KEY_ENV,
  alertSinkSecretAad,
  sealOpaqueSecret,
} from '@panoptes/models';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  AlertFlapSuppressor,
  SinkCircuitBreaker,
  runAlertSinksCycle,
  type SinkDispatchOptions,
} from './dispatch.js';

const START = new Date('2026-12-15T12:00:00.000Z');
const at = (minutes: number) => new Date(START.getTime() + minutes * 60_000);

let dir: string;
let keyFile: string;
const masterKey = randomBytes(32);

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), 'panoptes-delivery-'));
  keyFile = join(dir, 'master.key');
  await writeFile(keyFile, masterKey.toString('hex') + '\n', { mode: 0o600 });
});
afterAll(() => rm(dir, { recursive: true, force: true }));

const SINKS = {
  slack: {
    config: {},
    secret: 'https://hooks.slack.com/services/T11111111/B11111111/syntheticTokenValue1234',
  },
  pagerduty: { config: {}, secret: 'pd-routing-key-0123456789abcdef' },
  jira: {
    config: { site_url: 'https://acme-cloud.atlassian.net', project_key: 'SEC' },
    secret: 'jira-api-token-fixture-123456',
  },
  linear: { config: { team_id: 'team-sec' }, secret: 'lin_api_fixture_token_123456' },
} as const;

async function addSink(
  db: Sql,
  kind: keyof typeof SINKS,
  options: { minSeverity?: string; createdAt?: Date; name?: string } = {}
) {
  const createdAt = options.createdAt ?? at(-60);
  const [row] = await db<{ id: string }[]>`
    insert into alert_sinks (kind, name, enabled, min_severity, topics, target_config, created_at)
    values (${kind}, ${options.name ?? 'Northwind Ledger on-call'}, true,
            ${options.minSeverity ?? 'high'}, array['case_opened', 'case_raised'],
            ${db.json(SINKS[kind].config)}, ${createdAt})
    returning id`;
  const sealed = sealOpaqueSecret(alertSinkSecretAad(row!.id), SINKS[kind].secret, masterKey);
  await db`
    insert into alert_sink_secrets
      (sink_id, key_version, iv, ciphertext, auth_tag, secret_masked, secret_fingerprint, updated_at)
    values (${row!.id}, ${sealed.keyVersion}, ${sealed.iv}, ${sealed.ciphertext},
            ${sealed.authTag}, ${sealed.secretMasked}, ${sealed.secretFingerprint}, ${createdAt})`;
  return row!.id;
}

/** Inserts cases as the desk would, then moves the notices they publish onto the test clock. */
async function openCases(db: Sql, count: number, severity: string, now: Date) {
  const cases = await db<{ id: string }[]>`
    insert into cases (title, written_by_kind, severity)
    select 'Northwind Ledger review', 'system', ${severity} from generate_series(1, ${count}::int)
    returning id`;
  const ids = cases.map((c) => c.id);
  await db`update inbox_notices set created_at = ${now} where subject_id = any(${ids}::uuid[])`;
  return ids;
}

function sender(respond: (url: string) => number | 'unreachable' = () => 200) {
  const bodies: string[] = [];
  const attempts: string[] = [];
  const shared: SinkDispatchOptions = {
    fetcher: (input, init) => {
      const url = input instanceof Request ? input.url : String(input);
      attempts.push(url);
      const status = respond(url);
      if (status === 'unreachable') return Promise.reject(new Error('connection lost'));
      if (status < 300) bodies.push(typeof init?.body === 'string' ? init.body : '');
      return Promise.resolve(new Response('ok', { status }));
    },
    resolve: () => Promise.resolve(['93.184.216.34']),
    sleep: () => Promise.resolve(),
    circuitBreaker: new SinkCircuitBreaker(),
    flapSuppressor: new AlertFlapSuppressor(),
  };
  return {
    bodies,
    attempts,
    run: (db: Sql, now: Date, extra: SinkDispatchOptions = {}) =>
      runAlertSinksCycle(
        db,
        now,
        { [MODEL_KEY_ENCRYPTION_KEY_ENV]: keyFile },
        { ...shared, ...extra }
      ),
  };
}

const ledger = (db: Sql) => db<{ status: string }[]>`
  select status from alert_sink_deliveries order by delivered_at, id`;

describe('alert sink delivery', () => {
  it('sends a critical notice once', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'slack');
      const { run, bodies } = sender();
      await openCases(db, 1, 'critical', START);
      for (let i = 1; i < 20; i += 1) await run(db, at(i));
      expect(bodies).toHaveLength(1);
    }));

  it('sends a new critical notice ahead of a large backlog, then the rest', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'slack', { minSeverity: 'medium' });
      const { run, bodies } = sender();
      await openCases(db, 60, 'medium', START);
      await openCases(db, 5, 'low', START);
      await openCases(db, 1, 'critical', at(5));
      for (let i = 6; i < 12; i += 1) await run(db, at(i), { hourlyCap: 500 });
      expect(bodies).toHaveLength(61);
      expect(bodies[0]).toContain('[CRITICAL]');
    }));

  it('sends a notice exactly once after the destination recovers', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'slack');
      let code = 503;
      const { run, bodies } = sender(() => code);
      await openCases(db, 1, 'critical', START);
      await run(db, at(1));
      expect(bodies).toHaveLength(0);
      code = 200;
      await run(db, at(2));
      expect(bodies).toHaveLength(0);
      for (let i = 3; i < 40; i += 1) await run(db, at(i));
      expect(bodies).toHaveLength(1);
      expect(await ledger(db)).toEqual([{ status: 'failed' }, { status: 'sent' }]);
    }));

  it('stops after six failed rounds in the day', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'slack');
      const { run } = sender(() => 404);
      await openCases(db, 1, 'critical', START);
      for (let i = 1; i < 26 * 60; i += 15) await run(db, at(i));
      expect(await ledger(db)).toHaveLength(6);
    }));

  it('tries again at once with a new credential', () =>
    withRuntimeTestDb(async (db) => {
      const id = await addSink(db, 'slack');
      let code = 404;
      const { run, bodies } = sender(() => code);
      await openCases(db, 1, 'critical', START);
      for (const minute of [1, 5, 20]) await run(db, at(minute));
      code = 200;
      await run(db, at(21));
      expect(bodies).toHaveLength(0);
      await db`update alert_sink_secrets set updated_at = ${at(22)} where sink_id = ${id}`;
      await run(db, at(23));
      expect(bodies).toHaveLength(1);
    }));

  it('sends at once with a new credential after failures opened the circuit', () =>
    withRuntimeTestDb(async (db) => {
      const id = await addSink(db, 'slack');
      let code = 401;
      const { run, bodies } = sender(() => code);
      await openCases(db, 8, 'critical', START);
      await run(db, at(1));
      expect(await ledger(db)).toHaveLength(5);
      code = 200;
      await db`update alert_sink_secrets set updated_at = ${new Date(at(1).getTime() + 5_000)}
               where sink_id = ${id}`;
      await run(db, new Date(at(1).getTime() + 10_000));
      expect(bodies).toHaveLength(8);
    }));

  it('counts attempts the destination rate-limited toward the hourly cap', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'slack');
      const { run } = sender(() => 429);
      const circuitBreaker = new SinkCircuitBreaker({ failureThreshold: 1_000 });
      await openCases(db, 10, 'critical', START);
      for (let i = 1; i < 30; i += 1) await run(db, at(i), { hourlyCap: 4, circuitBreaker });
      expect(await ledger(db)).toHaveLength(4);
    }));

  it('keeps a real delivery error visible, and drops the cap message once nothing waits', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'slack');
      const lastError = async () =>
        (await db<{ last_error: string | null }[]>`select last_error from alert_sinks`)[0]!
          .last_error;
      let code = 404;
      const { run } = sender(() => code);
      await openCases(db, 4, 'critical', START);
      await run(db, at(1), { hourlyCap: 2 });
      expect(await lastError()).toBe('refused');
      code = 200;
      await run(db, at(70), { hourlyCap: 2 });
      expect(await lastError()).toBe('hourly_cap_exceeded');
      await db`update cases set status = 'closed'`;
      await run(db, at(71), { hourlyCap: 2 });
      expect(await lastError()).toBeNull();
    }));

  it('gives every sink its most severe notice each cycle, however many sinks there are', () =>
    withRuntimeTestDb(async (db) => {
      for (let i = 0; i < 30; i += 1) {
        await addSink(db, 'slack', { name: `Sink ${i}`, createdAt: at(i - 60) });
      }
      const { run, bodies } = sender();
      await openCases(db, 3, 'high', START);
      await openCases(db, 1, 'critical', START);
      await run(db, at(1));
      expect(bodies).toHaveLength(30);
      expect(bodies.every((body) => body.includes('[CRITICAL]'))).toBe(true);
    }));

  it('holds a notice over the hourly cap without ledger rows and sends it later', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'slack');
      const { run, bodies } = sender();
      await openCases(db, 2, 'critical', START);
      for (let i = 1; i < 12; i += 1) await run(db, at(i), { hourlyCap: 1 });
      expect(bodies).toHaveLength(1);
      expect(await ledger(db)).toHaveLength(1);
      expect(await db`select last_error from alert_sinks`).toEqual([
        { last_error: 'hourly_cap_exceeded' },
      ]);
      for (let i = 62; i < 65; i += 1) await run(db, at(i), { hourlyCap: 1 });
      expect(bodies).toHaveLength(2);
      expect(await db`select last_error from alert_sinks`).toEqual([{ last_error: null }]);
    }));

  it('keeps part of the hourly cap for critical notices', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'slack', { minSeverity: 'medium' });
      const { run, bodies } = sender();
      await openCases(db, 10, 'high', START);
      await run(db, at(1), { hourlyCap: 4 });
      expect(bodies).toHaveLength(3);
      await openCases(db, 2, 'critical', at(2));
      await run(db, at(3), { hourlyCap: 4 });
      expect(bodies).toHaveLength(4);
      expect(bodies[3]).toContain('[CRITICAL]');
    }));

  it('holds notices without ledger rows while the circuit is open', () =>
    withRuntimeTestDb(async (db) => {
      const id = await addSink(db, 'slack');
      const circuitBreaker = new SinkCircuitBreaker({
        failureThreshold: 1,
        baseCooldownMs: 600_000,
      });
      circuitBreaker.recordFailure(id, START.getTime());
      const { run, bodies } = sender();
      await openCases(db, 3, 'critical', START);
      for (let i = 0; i < 10; i += 1) await run(db, at(i), { circuitBreaker });
      expect(await ledger(db)).toHaveLength(0);
      await run(db, at(11), { circuitBreaker });
      expect(bodies).toHaveLength(3);
    }));

  it('still reaches a healthy sink while another has a failing backlog', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'pagerduty', { createdAt: at(-90) });
      await addSink(db, 'slack');
      const { run, bodies } = sender((url) => (url.includes('pagerduty') ? 503 : 200));
      await openCases(db, 40, 'critical', START);
      await run(db, at(1));
      expect(bodies.length).toBeGreaterThanOrEqual(12);
      for (let i = 2; i < 6; i += 1) await run(db, at(i));
      expect(bodies).toHaveLength(40);
    }));

  it('sends each case escalation under one incident key', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'pagerduty');
      const { run, bodies } = sender(() => 202);
      const [id] = await openCases(db, 1, 'medium', START);
      for (const [minute, severity] of [
        [1, 'high'],
        [3, 'critical'],
      ] as const) {
        await db`update cases set severity = ${severity} where id = ${id!}`;
        await db`update inbox_notices set created_at = ${at(minute)}
                 where kind = 'case_raised' and severity = ${severity}`;
        for (let i = 0; i < 2; i += 1) await run(db, at(minute + i));
      }
      expect(bodies.map((body) => JSON.parse(body) as object)).toMatchObject([
        { dedup_key: `panoptes:case:${id}:case_raised`, payload: { severity: 'error' } },
        { dedup_key: `panoptes:case:${id}:case_raised`, payload: { severity: 'critical' } },
      ]);
    }));

  it('does not resend what the previous release delivered', () =>
    withRuntimeTestDb(async (db) => {
      const sinkId = await addSink(db, 'slack');
      const { run, bodies } = sender();
      const [id] = await openCases(db, 1, 'critical', START);
      await db`
        insert into alert_sink_deliveries
          (sink_id, notice_id, subject_kind, subject_id, dedup_key, status, delivered_at)
        select ${sinkId}, n.id, 'case', n.subject_id, ${`panoptes:case:${id}:case_opened`}, 'sent',
               ${at(1)}
        from inbox_notices n`;
      for (let i = 2; i < 6; i += 1) await run(db, at(i));
      expect(bodies).toHaveLength(0);
    }));

  it('picks up what the previous release dropped at the hourly cap', () =>
    withRuntimeTestDb(async (db) => {
      const sinkId = await addSink(db, 'slack');
      const { run, bodies } = sender();
      const [id] = await openCases(db, 1, 'critical', START);
      await db`
        insert into alert_sink_deliveries
          (sink_id, notice_id, subject_kind, subject_id, dedup_key, status, error_class, delivered_at)
        select ${sinkId}, n.id, 'case', n.subject_id, ${`panoptes:case:${id}:case_opened`},
               'rate_limited', 'hourly_cap_exceeded', ${at(1)}
        from inbox_notices n`;
      await run(db, at(2));
      expect(bodies).toHaveLength(1);
    }));

  it('drops a retry once the case is closed', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'slack');
      let code = 503;
      const { run, attempts, bodies } = sender(() => code);
      await openCases(db, 1, 'critical', START);
      await run(db, at(1));
      const before = attempts.length;
      await db`update cases set status = 'closed'`;
      code = 200;
      for (let i = 3; i < 30; i += 1) await run(db, at(i));
      expect(bodies).toHaveLength(0);
      expect(attempts).toHaveLength(before);
    }));

  it('gives a new sink no backlog, and a sink switched back on its recent notices', () =>
    withRuntimeTestDb(async (db) => {
      const paused = await addSink(db, 'pagerduty');
      await db`update alert_sinks set enabled = false where id = ${paused}`;
      await openCases(db, 1, 'critical', START);
      await addSink(db, 'slack', { createdAt: at(5) });
      const { run, attempts } = sender(() => 202);
      await run(db, at(6));
      expect(attempts).toHaveLength(0);
      await db`update alert_sinks set enabled = true where id = ${paused}`;
      for (let i = 7; i < 12; i += 1) await run(db, at(i));
      expect(attempts).toEqual(['https://events.pagerduty.com/v2/enqueue']);
    }));

  it('sends only the newest reminder, under one incident key', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'pagerduty');
      await db`update alert_sinks set topics = array['unanswered']`;
      let code = 503;
      const { run, bodies } = sender(() => code);
      const [id] = await openCases(db, 1, 'critical', START);
      await db`update cases set opened_at = ${at(-90)} where id = ${id!}`;
      const remind = (now: Date, total: number) => db`
        select inbox_publish('unanswered', gen_random_uuid(), 'summary', null, 'critical', ${now},
                             null, ${total}::int, 1)`;
      await remind(at(1), 4);
      await run(db, at(2));
      await remind(at(241), 7);
      code = 202;
      for (let i = 242; i < 260; i += 1) await run(db, at(i));
      expect(bodies.map((body) => JSON.parse(body) as object)).toMatchObject([
        {
          dedup_key: 'panoptes:unanswered',
          payload: { summary: expect.stringContaining('7 high or critical items') as string },
        },
      ]);
    }));

  it('retries a lost connection, except where that could open a second ticket', () =>
    withRuntimeTestDb(async (db) => {
      for (const kind of ['jira', 'linear', 'slack'] as const) await addSink(db, kind);
      let lost = true;
      const { run, bodies, attempts } = sender(() => (lost ? 'unreachable' : 200));
      await openCases(db, 1, 'critical', START);
      await run(db, at(1));
      lost = false;
      for (let i = 3; i < 90; i += 5) await run(db, at(i));
      expect(bodies).toHaveLength(1);
      expect(attempts.filter((url) => url.includes('atlassian'))).toHaveLength(1);
      expect(attempts.filter((url) => url.includes('linear'))).toHaveLength(1);
    }));

  const issue = (fields: object) => JSON.stringify({ data: { issueCreate: fields } });
  it.each([
    ['a reply that was cut off', issue({ success: true }).slice(0, -4), 1],
    ['an empty reply', '', 1],
    ['a reply without a result', '{"data":{}}', 1],
    [
      'a created issue with an unusable link',
      issue({ success: true, issue: { url: 'a'.repeat(301) } }),
      1,
    ],
    ['a refusal', issue({ success: false }), 3],
    ['an error', '{"data":null,"errors":[{"message":"Entity not found"}]}', 3],
  ])('after %s from Linear, sends the right number of requests', (_name, reply, requests) =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'linear');
      const { run } = sender();
      await openCases(db, 1, 'critical', START);
      let sent = 0;
      const fetcher = () => {
        sent += 1;
        return Promise.resolve(new Response(reply, { status: 200 }));
      };
      for (const minute of [1, 4, 20]) await run(db, at(minute), { fetcher });
      expect(sent).toBe(requests);
    })
  );
});

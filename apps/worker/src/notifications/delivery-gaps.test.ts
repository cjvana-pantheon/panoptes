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
  options: {
    minSeverity?: string;
    createdAt?: Date;
    name?: string;
    topics?: readonly string[];
  } = {}
) {
  const createdAt = options.createdAt ?? at(-60);
  const [row] = await db<{ id: string }[]>`
    insert into alert_sinks (kind, name, enabled, min_severity, topics, target_config, created_at)
    values (${kind}, ${options.name ?? 'Northwind Ledger on-call'}, true,
            ${options.minSeverity ?? 'high'}, ${[...(options.topics ?? ['case_opened', 'case_raised'])]},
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

/** Raises a case, then moves the notice it publishes onto the test clock. */
async function raiseCase(db: Sql, id: string, severity: string, now: Date) {
  await db`update cases set severity = ${severity} where id = ${id}`;
  await db`update inbox_notices set created_at = ${now}
           where kind = 'case_raised' and subject_id = ${id} and severity = ${severity}`;
}

const refused = () =>
  Object.assign(new Error('refused'), { syscall: 'connect', code: 'ECONNREFUSED' });

function sender(respond: (url: string) => number | 'unreachable' | 'refused' = () => 200) {
  const bodies: string[] = [];
  const attempts: string[] = [];
  const shared: SinkDispatchOptions = {
    fetcher: (input, init) => {
      const url = input instanceof Request ? input.url : String(input);
      attempts.push(url);
      const status = respond(url);
      if (status === 'unreachable') return Promise.reject(new Error('connection lost'));
      if (status === 'refused') return Promise.reject(refused());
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

// What the form in Integrations selects for a new sink. It has no topic of its own for escalations.
const FORM_TOPICS = ['finding', 'alert', 'case_opened', 'overdue', 'unanswered'];

describe('case escalations with the topics of the form', () => {
  it.each([
    ['slack', 'high', ['medium', 'critical'], 1],
    ['slack', 'high', ['high', 'critical'], 2],
    ['slack', 'high', ['medium', 'high', 'critical'], 2],
    ['pagerduty', 'critical', ['high', 'critical'], 1],
    // A ticket tracker gets one ticket for a case, when it first reaches the floor.
    ['jira', 'high', ['medium', 'critical'], 1],
    ['jira', 'high', ['high', 'critical'], 1],
    ['jira', 'high', ['medium', 'high', 'critical'], 1],
    ['linear', 'high', ['medium', 'critical'], 1],
    ['linear', 'high', ['high', 'critical'], 1],
  ] as const)('%s with floor %s and a case going %j sends %i', (kind, floor, steps, sends) =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, kind, { minSeverity: floor, topics: FORM_TOPICS });
      const { run, bodies } = sender(() => (kind === 'pagerduty' ? 202 : 200));
      const [id] = await openCases(db, 1, steps[0], START);
      await run(db, at(1));
      for (const [index, severity] of steps.slice(1).entries()) {
        await raiseCase(db, id!, severity, at(10 * (index + 1)));
        for (let i = 1; i < 4; i += 1) await run(db, at(10 * (index + 1) + i));
      }
      expect(bodies).toHaveLength(sends);
      if (kind !== 'jira' || steps[0] === 'medium') {
        expect(bodies.at(-1)).toMatch(kind === 'pagerduty' ? /"critical"/ : /\[(CRITICAL|HIGH)\]/);
      }
    })
  );

  it('opens one ticket for a case raised before the first check', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'jira', { topics: FORM_TOPICS });
      const { run, bodies } = sender(() => 201);
      const [id] = await openCases(db, 1, 'high', START);
      await raiseCase(db, id!, 'critical', START);
      for (let i = 1; i < 6; i += 1) await run(db, at(i));
      expect(bodies).toHaveLength(1);
    }));

  it('opens no second ticket when the first answer was lost and the case is raised', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'jira', { topics: FORM_TOPICS });
      let lost = true;
      const { run, attempts } = sender(() => (lost ? 'unreachable' : 201));
      const [id] = await openCases(db, 1, 'high', START);
      await run(db, at(1));
      lost = false;
      await raiseCase(db, id!, 'critical', at(5));
      for (let i = 6; i < 20; i += 1) await run(db, at(i));
      expect(attempts).toHaveLength(1);
    }));

  it('opens the ticket on an escalation when the opening never got one', () =>
    withRuntimeTestDb(async (db) => {
      const sink = await addSink(db, 'jira', { topics: FORM_TOPICS, createdAt: at(-60) });
      await db`update alert_sinks set enabled = false where id = ${sink}`;
      const { run, bodies } = sender(() => 201);
      const [id] = await openCases(db, 1, 'high', START);
      await run(db, at(1));
      const later = 3 * 24 * 60;
      await db`update alert_sinks set enabled = true where id = ${sink}`;
      await run(db, at(later));
      expect(bodies).toHaveLength(0);
      await raiseCase(db, id!, 'critical', at(later + 1));
      for (let i = 2; i < 5; i += 1) await run(db, at(later + i));
      expect(bodies).toHaveLength(1);
      expect(bodies[0]).toContain('[CRITICAL]');
    }));

  it('sends no escalations to a sink without the topic for new cases', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'slack', { topics: ['finding'] });
      const { run, attempts } = sender();
      const [id] = await openCases(db, 1, 'medium', START);
      await raiseCase(db, id!, 'critical', at(1));
      await run(db, at(2));
      expect(attempts).toHaveLength(0);
    }));
});

describe('a connection that never opened', () => {
  it.each(['jira', 'linear', 'slack'] as const)('is tried again for %s', (kind) =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, kind);
      let down = true;
      const { run, bodies } = sender(() => (down ? 'refused' : 200));
      await openCases(db, 1, 'critical', START);
      await run(db, at(1));
      const [failure] = await db`select status, error_class from alert_sink_deliveries`;
      expect(failure).toEqual({
        status: 'failed',
        error_class: kind === 'slack' ? 'unreachable' : 'not_connected',
      });
      down = false;
      for (let i = 2; i < 90; i += 4) await run(db, at(i));
      expect(bodies).toHaveLength(1);
    })
  );
});

describe('operational topics', () => {
  const propose = (db: Sql, target = 'one') => db`
    insert into response_actions
      (source, digest, expires_at, reason, action, target_kind, target_id, proposed_by_kind)
    values ('manual-staging', repeat('a', 64), ${at(24 * 60)}, 'Review access', 'review', 'sample',
            ${target}, 'system')`;
  const onClock = (db: Sql, now: Date) => db`update inbox_notices set created_at = ${now}`;

  it.each(['info', 'high', 'critical'])('reach a sink with floor %s', (minSeverity) =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'slack', {
        minSeverity,
        topics: ['proposal', 'response', 'provider_stale', 'log_source_stopped', 'job_failed'],
      });
      const { run, bodies } = sender();
      await propose(db);
      await onClock(db, START);
      await run(db, at(1));
      expect(bodies).toHaveLength(1);
      expect(bodies[0]).toContain('[MEDIUM] Panoptes: A manual response needs approval.');

      await db`update response_actions set state = 'approved'`;
      await db`update response_actions set state = 'failed'`;
      await onClock(db, at(2));
      await run(db, at(3));
      expect(bodies).toHaveLength(2);
      expect(bodies[1]).toContain('[MEDIUM] Panoptes: Response failed.');

      await db`insert into jobs (kind, state) select 'summary', 'failed' from generate_series(1, 3)`;
      await onClock(db, at(4));
      await run(db, at(5));
      expect(bodies).toHaveLength(3);
      expect(bodies[2]).toContain('Three consecutive jobs');

      await db`
        insert into provider_feeds
          (source, provider, label, configured, current_scope, created_at, next_attempt_at)
        values ('provider-github', 'github', 'Public demo', true, true, ${at(-60)}, ${at(-60)})`;
      await db`
        with h as (
          insert into inbox_health (kind, fingerprint, since_at)
          values ('provider', md5('provider-github')::uuid, ${at(-60)}) returning id)
        select inbox_publish('provider_stale', id, 'provider', id, null, ${at(6)}) from h`;
      await run(db, at(7));
      expect(bodies).toHaveLength(4);
      expect(bodies[3]).toContain('A provider feed has not updated');

      await db`
        with h as (
          insert into inbox_health (kind, fingerprint, since_at, label, notice_key)
          values ('log_source', md5('waf_http:edge-waf.example.com')::uuid, ${at(-600)},
            'waf_http:edge-waf.example.com', gen_random_uuid())
          returning id, notice_key)
        select inbox_publish('log_source_stopped', notice_key, 'log_source', id, null, ${at(8)}) from h`;
      await run(db, at(9));
      expect(bodies).toHaveLength(5);
      expect(bodies[4]).toContain('A SIEM log source has stopped sending events.');
      expect(bodies[4]).not.toContain('edge-waf.example.com');
    })
  );

  it('leave routine outcomes and missed deadlines under the floor', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'slack', { topics: ['response', 'overdue', 'digest'] });
      const { run, bodies } = sender();
      await propose(db);
      await db`update response_actions set state = 'approved'`;
      await db`update response_actions set state = 'done'`;
      const [id] = await openCases(db, 1, 'medium', START);
      await db`update cases set opened_at = ${at(-400 * 24 * 60)} where id = ${id!}`;
      await db`
        select inbox_publish('overdue', md5(kind || id::text ||
                 extract(epoch from due_at)::text)::uuid, 'case', id, severity, ${START})
        from workflow_tickets`;
      await db`select inbox_publish('digest', gen_random_uuid(), 'summary', null, null, ${START},
                                    null, 1, 1, 1)`;
      await onClock(db, START);
      await run(db, at(1));
      expect(bodies).toHaveLength(0);
      await db`update alert_sinks set min_severity = 'info'`;
      await run(db, at(2));
      expect(bodies).toHaveLength(3);
    }));
});

describe('PagerDuty incidents follow the work', () => {
  interface Event {
    event_action: string;
    dedup_key: string;
    payload?: { severity: string; summary: string };
  }
  const events = (bodies: readonly string[]) =>
    bodies.map((body) => {
      const event = JSON.parse(body) as Event;
      return [event.event_action, event.dedup_key] as const;
    });
  const last = (bodies: readonly string[]) => JSON.parse(bodies.at(-1)!) as Event;
  const minutes = async (from: number, to: number, each: (now: Date) => Promise<unknown>) => {
    for (let i = from; i < to; i += 1) await each(at(i));
  };

  it('resolves the incident once when the case closes', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'pagerduty', { topics: FORM_TOPICS });
      const { run, bodies } = sender(() => 202);
      const [id] = await openCases(db, 1, 'critical', START);
      await minutes(1, 5, (now) => run(db, now));
      const key = `panoptes:case:${id}:case_opened`;
      expect(events(bodies)).toEqual([['trigger', key]]);
      await db`update cases set status = 'closed'`;
      await minutes(5, 12, (now) => run(db, now));
      await minutes(26 * 60, 26 * 60 + 3, (now) => run(db, now));
      expect(events(bodies)).toEqual([
        ['trigger', key],
        ['resolve', key],
      ]);
      expect(last(bodies)).not.toHaveProperty('payload');
      expect(await ledger(db)).toEqual([{ status: 'sent' }, { status: 'sent' }]);
    }));

  it('keeps an incident open while only the severity changes', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'pagerduty', { topics: FORM_TOPICS });
      const { run, bodies } = sender(() => 202);
      const [id] = await openCases(db, 1, 'high', START);
      await run(db, at(1));
      await raiseCase(db, id!, 'critical', at(2));
      await run(db, at(3));
      await db`update cases set severity = 'low'`;
      await minutes(4, 9, (now) => run(db, now));
      expect(events(bodies).map(([action]) => action)).toEqual(['trigger', 'trigger']);
    }));

  it('resolves every incident of a case, and pages once when the case reopens', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'pagerduty', { topics: FORM_TOPICS });
      const { run, bodies } = sender(() => 202);
      const [id] = await openCases(db, 1, 'high', START);
      await run(db, at(1));
      await raiseCase(db, id!, 'critical', at(2));
      await run(db, at(3));
      const opened = `panoptes:case:${id}:case_opened`;
      const raised = `panoptes:case:${id}:case_raised`;
      await db`update cases set status = 'closed'`;
      await minutes(4, 7, (now) => run(db, now));
      expect(events(bodies).slice(2).sort()).toEqual([
        ['resolve', opened],
        ['resolve', raised],
      ]);

      await db`update cases set status = 'open'`;
      await minutes(7, 12, (now) => run(db, now));
      expect(events(bodies).slice(4)).toEqual([['trigger', raised]]);
      expect(last(bodies).payload).toMatchObject({
        severity: 'critical',
        summary: `A closed case is open again. Case ${id!.slice(0, 8)}, severity critical`,
      });

      await db`update cases set status = 'closed'`;
      await minutes(12, 15, (now) => run(db, now));
      await db`update cases set status = 'open'`;
      await minutes(15, 18, (now) => run(db, now));
      expect(events(bodies).slice(5)).toEqual([
        ['resolve', raised],
        ['trigger', raised],
      ]);
    }));

  it('sends one page when a case reopens and is raised at once', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'pagerduty', { topics: FORM_TOPICS });
      const { run, bodies } = sender(() => 202);
      const [id] = await openCases(db, 1, 'high', START);
      await run(db, at(1));
      await db`update cases set status = 'closed'`;
      await run(db, at(2));
      await db`update cases set status = 'open'`;
      await raiseCase(db, id!, 'critical', at(3));
      await minutes(4, 8, (now) => run(db, now));
      expect(events(bodies)).toEqual([
        ['trigger', `panoptes:case:${id}:case_opened`],
        ['resolve', `panoptes:case:${id}:case_opened`],
        ['trigger', `panoptes:case:${id}:case_raised`],
      ]);
    }));

  it('does not page a reopened case that is below the floor or no longer wanted', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'pagerduty', { topics: FORM_TOPICS });
      const { run, bodies } = sender(() => 202);
      await openCases(db, 1, 'high', START);
      await run(db, at(1));
      await db`update cases set status = 'closed'`;
      await run(db, at(2));
      await db`update cases set severity = 'low'`;
      await db`update cases set status = 'open'`;
      await run(db, at(3));
      await db`update alert_sinks set topics = array['finding']`;
      await db`update cases set severity = 'high'`;
      await run(db, at(4));
      expect(events(bodies).map(([action]) => action)).toEqual(['trigger', 'resolve']);
    }));

  it('pages again for a detection that returns, and for a finding that reopens', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'pagerduty', { topics: FORM_TOPICS });
      const { run, bodies } = sender(() => 202);
      const [detection] = await db<{ id: string }[]>`
        insert into edr_detections (fingerprint, rule_id, hostname, severity, title, summary,
          first_seen_at, last_seen_at, created_at, updated_at)
        values ('fixture-1', 'edr:fixture', 'ledger-api.example.com', 'critical', 'Fixture',
                'Fixture', ${START}, ${START}, ${START}, ${START}) returning id`;
      const [finding] = await db<{ id: string }[]>`
        with a as (insert into assets (kind, key, name)
          values ('repo', 'demo/api-service', 'demo/api-service') returning id)
        insert into findings (asset_id, source, fingerprint, rule_id, title, severity)
        select id, 'scanner', 'fixture', 'fixture-rule', 'Fixture', 'high' from a returning id`;
      await db`update inbox_notices set created_at = ${START}`;
      await run(db, at(1));
      const keys = [
        `panoptes:alert:${detection!.id}:alert`,
        `panoptes:finding:${finding!.id}:finding`,
      ];
      expect(events(bodies)).toEqual(keys.map((key) => ['trigger', key]));

      await db`update edr_detections set status = 'resolved', triaged_at = ${at(2)}`;
      await db`update findings set severity = 'medium'`;
      await run(db, at(3));
      expect(events(bodies).slice(2)).toEqual([['resolve', keys[0]]]);
      await db`update findings set status = 'fixed', resolved_at = ${at(4)}`;
      await run(db, at(5));
      expect(events(bodies).slice(3)).toEqual([['resolve', keys[1]]]);

      await db`update edr_detections
               set status = 'open', last_seen_at = ${at(6)}, updated_at = ${at(6)}`;
      await db`update findings set status = 'open', severity = 'high', resolved_at = null`;
      await minutes(7, 10, (now) => run(db, now));
      expect(events(bodies).slice(4).sort()).toEqual(keys.map((key) => ['trigger', key]));
    }));

  it('resolves the reminder when no work waits, so the next one pages', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'pagerduty', { topics: ['unanswered'] });
      const { run, bodies } = sender(() => 202);
      const wait = async (from: number) => {
        const [id] = await openCases(db, 1, 'critical', at(from));
        await db`update cases set opened_at = ${at(from - 90)} where id = ${id!}`;
        await db`select inbox_publish('unanswered', gen_random_uuid(), 'summary', null, 'critical',
                                      ${at(from)}, null, 1, 1)`;
        return id!;
      };
      await wait(0);
      await minutes(1, 4, (now) => run(db, now));
      const second = await wait(5);
      await db`update cases set status = 'closed' where id <> ${second}`;
      await minutes(6, 9, (now) => run(db, now));
      expect(events(bodies).map(([action]) => action)).toEqual(['trigger', 'trigger']);
      await db`update cases set status = 'closed'`;
      await minutes(9, 12, (now) => run(db, now));
      await wait(2 * 24 * 60);
      await run(db, at(2 * 24 * 60 + 1));
      expect(events(bodies)).toEqual(
        ['trigger', 'trigger', 'resolve', 'trigger'].map((action) => [
          action,
          'panoptes:unanswered',
        ])
      );
    }));

  it('resolves a missed deadline that moved, and a decided approval', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'pagerduty', { minSeverity: 'info', topics: ['overdue', 'proposal'] });
      const { run, bodies } = sender(() => 202);
      const [id] = await openCases(db, 1, 'high', START);
      await db`update cases set opened_at = ${at(-400 * 24 * 60)} where id = ${id!}`;
      await db`
        select inbox_publish('overdue', md5(kind || id::text ||
                 extract(epoch from due_at)::text)::uuid, 'case', id, severity, ${START})
        from workflow_tickets`;
      const [action] = await db<{ id: string }[]>`
        insert into response_actions
          (source, digest, expires_at, reason, action, target_kind, target_id, proposed_by_kind)
        values ('manual-staging', repeat('a', 64), ${at(24 * 60)}, 'Review access', 'review',
                'sample', 'one', 'system') returning id`;
      await db`update inbox_notices set created_at = ${START}`;
      await minutes(1, 3, (now) => run(db, now));
      expect(bodies).toHaveLength(2);
      await db`update cases set opened_at = ${at(-10)} where id = ${id!}`;
      await db`update response_actions set state = 'approved'`;
      await minutes(3, 6, (now) => run(db, now));
      expect(events(bodies).slice(2).sort()).toEqual([
        ['resolve', `panoptes:case:${id}:overdue`],
        ['resolve', `panoptes:notice:${action!.id}:proposal`],
      ]);
    }));

  it('leaves resolves out of the hourly cap, and stops trying after six failed rounds', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'pagerduty');
      let code = 202;
      const { run, bodies } = sender(() => code);
      await openCases(db, 2, 'critical', START);
      await run(db, at(1), { hourlyCap: 3 });
      await db`update cases set status = 'closed'`;
      await run(db, at(50), { hourlyCap: 3 });
      // Two pages and two resolves went out this hour, and only the pages count.
      await openCases(db, 1, 'critical', at(54));
      await run(db, at(55), { hourlyCap: 3 });
      expect(events(bodies).map(([action]) => action)).toEqual([
        'trigger',
        'trigger',
        'resolve',
        'resolve',
        'trigger',
      ]);

      code = 404;
      await db`update cases set status = 'closed'`;
      for (let i = 56; i < 40 * 60; i += 15) await run(db, at(i));
      expect((await ledger(db)).filter((row) => row.status === 'failed')).toHaveLength(6);
    }));

  it('resolves at once while many reopened cases wait for the hourly cap', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'pagerduty', { name: 'Northwind Ledger desk', createdAt: at(-90) });
      await addSink(db, 'pagerduty', { minSeverity: 'critical' });
      const { run, bodies } = sender(() => 202);
      const backlog = await openCases(db, 30, 'high', START);
      await minutes(1, 3, (now) => run(db, now, { hourlyCap: 500 }));
      await db`update cases set status = 'closed'`;
      await minutes(3, 5, (now) => run(db, now, { hourlyCap: 500 }));
      const [urgent] = await openCases(db, 1, 'critical', at(5));
      await run(db, at(6), { hourlyCap: 500 });
      expect(bodies).toHaveLength(62);

      await db`update cases set status = 'open' where id = any(${backlog}::uuid[])`;
      await db`update cases set status = 'closed' where id = ${urgent!}`;
      await run(db, at(7), { hourlyCap: 1 });
      const key = `panoptes:case:${urgent}:case_opened`;
      expect(events(bodies).slice(62)).toEqual([
        ['resolve', key],
        ['resolve', key],
      ]);
    }));

  it('takes turns between sinks when many incidents close at once', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'pagerduty', { name: 'Northwind Ledger desk', topics: ['case_opened'] });
      await addSink(db, 'pagerduty', { topics: ['finding'] });
      const { run, bodies } = sender(() => 202);
      await openCases(db, 30, 'high', START);
      const [finding] = await db<{ id: string }[]>`
        with a as (insert into assets (kind, key, name)
          values ('repo', 'demo/api-service', 'demo/api-service') returning id)
        insert into findings (asset_id, source, fingerprint, rule_id, title, severity)
        select id, 'scanner', 'fixture', 'fixture-rule', 'Fixture', 'high' from a returning id`;
      await db`update inbox_notices set created_at = ${at(1)} where subject_id = ${finding!.id}`;
      await minutes(2, 4, (now) => run(db, now, { hourlyCap: 500 }));
      expect(bodies).toHaveLength(31);
      await db`update cases set status = 'closed'`;
      await db`update findings set status = 'fixed', resolved_at = ${at(4)}`;
      await run(db, at(5));
      expect(bodies).toHaveLength(56);
      expect(events(bodies)).toContainEqual(['resolve', `panoptes:finding:${finding!.id}:finding`]);
      await run(db, at(6));
      expect(bodies).toHaveLength(62);
    }));

  it('pages the most severe reopened case first', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'pagerduty');
      const { run, bodies } = sender(() => 202);
      await openCases(db, 30, 'high', START);
      const [urgent] = await openCases(db, 1, 'critical', at(1));
      await minutes(2, 4, (now) => run(db, now, { hourlyCap: 500 }));
      await db`update cases set status = 'closed'`;
      await minutes(4, 6, (now) => run(db, now, { hourlyCap: 500 }));
      expect(bodies).toHaveLength(62);
      await db`update cases set status = 'open'`;
      await run(db, at(70), { hourlyCap: 4 });
      expect(events(bodies)[62]).toEqual(['trigger', `panoptes:case:${urgent}:case_opened`]);
    }));

  it('resolves a stopped log source incident once its last source is heard again', () =>
    withRuntimeTestDb(async (db) => {
      await addSink(db, 'pagerduty', { topics: ['log_source_stopped'] });
      const { run, bodies } = sender(() => 202);
      const shared = '00000000-0000-4000-8000-0000000000aa';
      const [first] = await db<{ id: string }[]>`
        insert into inbox_health (kind, fingerprint, since_at, label, notice_key)
        select 'log_source', md5(name)::uuid, ${START}, name, ${shared}::uuid
        from unnest(array['waf_http:log-a', 'waf_http:log-b']) as name returning id`;
      await db`select inbox_publish('log_source_stopped', ${shared}, 'log_source', ${first!.id}, null, ${START}, null, 2)`;
      await run(db, at(1));
      expect(events(bodies).map(([action]) => action)).toEqual(['trigger']);

      await db`delete from inbox_health where label = 'waf_http:log-a'`;
      await minutes(2, 5, (now) => run(db, now));
      expect(events(bodies)).toHaveLength(1);

      await db`delete from inbox_health where label = 'waf_http:log-b'`;
      await minutes(6, 9, (now) => run(db, now));
      const [[, key]] = events(bodies) as [[string, string]];
      expect(events(bodies)).toEqual([
        ['trigger', key],
        ['resolve', key],
      ]);
    }));

  it('sends nothing for a sink that is off, and never resolves on Slack', () =>
    withRuntimeTestDb(async (db) => {
      const pager = await addSink(db, 'pagerduty');
      await addSink(db, 'slack');
      const { run, attempts } = sender(() => 200);
      await openCases(db, 1, 'critical', START);
      await run(db, at(1));
      expect(attempts).toHaveLength(2);
      await db`update alert_sinks set enabled = false where id = ${pager}`;
      await db`update cases set status = 'closed'`;
      await run(db, at(2));
      expect(attempts).toHaveLength(2);
      await db`update alert_sinks set enabled = true where id = ${pager}`;
      await minutes(3, 6, (now) => run(db, now));
      expect(attempts).toHaveLength(3);
    }));
});

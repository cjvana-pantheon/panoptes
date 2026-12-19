// What the posture engine does to findings, against a real database as the runtime role and a
// stand-in for the GitHub REST API on loopback (no live GitHub call): a finding keeps the
// fingerprint the first build gave it, a rerun refreshes it rather than adding one, a check that
// passes closes only the engine's own finding, a person's decision stays, and an answer GitHub
// refuses (bad token, missing permission, rate limit) files and closes nothing.
//
// The stand-in relies on status codes alone, as the engine does. Its bodies are the messages
// GitHub documents for those answers; nothing reads them.

import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { DEPENDABOT_CHECK_NAMES, GITHUB_SETTINGS_CHECK_NAMES } from '@panoptes/capabilities';
import { type Job, codeAnchor, fingerprint, jobFromRow } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';
import type { JobContext } from '../loop.js';
import { TokenUnavailable } from '../token.js';
import { DEPENDABOT_CHECKS, dependabotCheck } from './dependabot.js';
import { GITHUB_SETTINGS_CHECKS } from './settings.js';

const fixture = z
  .object({
    dependabot_checks: z.array(z.string()),
    github_checks: z.array(z.string()),
    not_parsed_rule: z.string(),
    cases: z.array(
      z.object({
        source: z.string(),
        rule_id: z.string(),
        asset_key: z.string(),
        anchor: z.string().optional(),
        fingerprint: z.string().regex(/^[0-9a-f]{64}$/),
      })
    ),
    anchors: z.array(
      z.object({
        path: z.string(),
        snippet: z.string(),
        occurrence: z.number(),
        anchor: z.string(),
      })
    ),
  })
  .parse(
    JSON.parse(readFileSync(new URL('../fixtures/old-fingerprints.json', import.meta.url), 'utf8'))
  );

const DAY_ONE = new Date('2026-12-11T12:00:00.000Z');
const DAY_TWO = new Date('2026-12-12T12:00:00.000Z');
const DAY_THREE = new Date('2026-12-13T12:00:00.000Z');
// Stand-ins built from parts, not tokens of any service.
const GOOD = ['test', 'only', 'scanner', 'Qm3'].join('-');
const ROTATED = ['test', 'only', 'scanner', 'Vt8'].join('-');
const REPO = '/repos/acme/app';

interface Stub {
  accepts: string;
  mode: 'ok' | 'rate_limited' | 'no_permission';
  private: boolean;
  config: boolean;
}
let stub: Stub;
let base = '';
let server: ReturnType<typeof createServer>;
const seenAuth: string[] = [];

beforeAll(async () => {
  server = createServer((request, response) => {
    const url = new URL(request.url ?? '/', 'http://stub');
    const auth = request.headers.authorization ?? '';
    seenAuth.push(auth);
    const send = (status: number, value: unknown, headers: Record<string, string> = {}): void => {
      response.writeHead(status, { 'content-type': 'application/json', ...headers });
      response.end(JSON.stringify(value));
    };
    if (auth !== `Bearer ${stub.accepts}`) return send(401, { message: 'Bad credentials' });
    if (stub.mode === 'rate_limited')
      return send(
        403,
        { message: 'API rate limit exceeded for user ID 1.' },
        { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1797076800' }
      );
    if (stub.mode === 'no_permission')
      return send(403, { message: 'Resource not accessible by personal access token' });
    if (url.pathname === REPO)
      return send(200, {
        default_branch: 'main',
        private: stub.private,
        visibility: stub.private ? 'private' : 'public',
        owner: { login: 'acme', type: 'User' },
        // Not an admin: the Administration endpoints are not asked, so their checks do not run.
        permissions: { admin: false, push: true, pull: true },
      });
    if (url.pathname === `${REPO}/rules/branches/main`) return send(200, []);
    if (url.pathname === `${REPO}/contents/.github/dependabot.yml` && stub.config) {
      response.writeHead(200, { 'content-type': 'text/plain' });
      response.end(
        'version: 2\nupdates:\n  - package-ecosystem: "npm"\n    directory: "/"\n' +
          '    schedule: { interval: "weekly" }\n'
      );
      return;
    }
    if (url.pathname === `${REPO}/pulls`) return send(200, []);
    return send(404, { message: 'Not Found' });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('the stand-in has no port');
  base = `http://127.0.0.1:${String(address.port)}`;
});

afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

function jobOf(): Job {
  return jobFromRow({
    id: '00000000-0000-4000-8000-0000000000bd',
    kind: 'dependabot.check',
    payload: { repo: 'acme.example' },
    state: 'claimed',
    priority: 0,
    run_after: DAY_ONE,
    attempts: 1,
    max_attempts: 3,
    lease_seconds: 900,
    claimed_by: null,
    claimed_at: DAY_ONE,
    heartbeat_at: DAY_ONE,
    result: null,
    error: null,
    dedupe_key: null,
    created_at: DAY_ONE,
    finished_at: null,
  });
}

async function run(
  db: Sql,
  at: Date,
  token: () => Promise<string | undefined> = () => Promise.resolve(GOOD)
): Promise<Record<string, unknown>> {
  const handler = dependabotCheck({ token, apiUrl: base, now: () => at });
  const ctx: JobContext = {
    db,
    heartbeat: () => Promise.resolve(),
    signal: new AbortController().signal,
  };
  return z.record(z.string(), z.unknown()).parse(await handler(jobOf(), ctx));
}

async function watch(db: Sql): Promise<void> {
  await db`
    insert into repos (name, url, branches, created_at, updated_at)
    values ('acme.example', 'https://github.com/acme/app.git', ${['main']},
            ${DAY_ONE}, ${DAY_ONE})`;
}

const row = z.object({
  rule_id: z.string(),
  source: z.string(),
  status: z.string(),
  fingerprint: z.string(),
  asset_key: z.string(),
  first_seen_at: z.date(),
  last_seen_at: z.date(),
});
async function findings(db: Sql): Promise<z.output<typeof row>[]> {
  const rows = await db`
    select f.rule_id, f.source, f.status, f.fingerprint, a.key as asset_key, f.first_seen_at,
           f.last_seen_at
    from findings f join assets a on a.id = f.asset_id order by f.source, f.rule_id, a.key`;
  return rows.map((value) => row.parse(value));
}
const brief = async (db: Sql): Promise<string[]> =>
  (await findings(db)).map((f) => `${f.source} ${f.rule_id} ${f.status}`);

function expected(ruleId: string, assetKey: string, anchor?: string): string {
  const found = fixture.cases.filter(
    (item) => item.rule_id === ruleId && item.asset_key === assetKey && item.anchor === anchor
  );
  if (found.length !== 1 || found[0] === undefined) throw new Error('no single fixture case');
  return found[0].fingerprint;
}

describe('fingerprints of the first build', () => {
  it('are reproduced for every recorded case, and its check lists are the ones ported', () => {
    expect(fixture.cases.length).toBeGreaterThanOrEqual(70);
    for (const item of fixture.cases)
      expect(
        fingerprint({
          source: item.source,
          ruleId: item.rule_id,
          assetKey: item.asset_key,
          ...(item.anchor === undefined ? {} : { anchor: item.anchor }),
        }),
        JSON.stringify(item)
      ).toBe(item.fingerprint);
    for (const item of fixture.anchors)
      expect(codeAnchor(item.path, item.snippet, item.occurrence), JSON.stringify(item)).toBe(
        item.anchor
      );
    // A check renamed or dropped here would file under a new fingerprint and orphan the old one.
    expect([...DEPENDABOT_CHECKS]).toEqual(fixture.dependabot_checks);
    expect([...GITHUB_SETTINGS_CHECKS]).toEqual(fixture.github_checks);
    // posture.checks lists the same checks under the same names.
    expect([...DEPENDABOT_CHECK_NAMES]).toEqual(fixture.dependabot_checks);
    expect([...GITHUB_SETTINGS_CHECK_NAMES]).toEqual(fixture.github_checks);
  });
});

describe('posture findings', () => {
  it('files under the first build fingerprints, and a rerun refreshes rather than adds', () =>
    withRuntimeTestDb(async (db) => {
      await watch(db);
      stub = { accepts: GOOD, mode: 'ok', private: false, config: false };
      const first = await run(db, DAY_ONE);
      expect(first).toMatchObject({ findings_created: 2, findings_closed: 0 });
      const filed = await findings(db);
      expect(filed.map((f) => [f.source, f.rule_id, f.asset_key, f.status])).toEqual([
        ['posture', 'dependabot:config_parses', 'repo:acme.example', 'open'],
        ['posture', 'github:visibility', 'repo:acme.example', 'open'],
      ]);
      for (const finding of filed)
        expect(finding.fingerprint, finding.rule_id).toBe(
          expected(finding.rule_id, 'repo:acme.example')
        );
      expect(filed.every((f) => f.first_seen_at.getTime() === DAY_ONE.getTime())).toBe(true);

      const second = await run(db, DAY_TWO);
      expect(second).toMatchObject({ findings_created: 0, findings_closed: 0 });
      const again = await findings(db);
      expect(again).toHaveLength(2);
      expect(again.map((f) => f.fingerprint)).toEqual(filed.map((f) => f.fingerprint));
      expect(again.every((f) => f.first_seen_at.getTime() === DAY_ONE.getTime())).toBe(true);
      expect(again.every((f) => f.last_seen_at.getTime() === DAY_TWO.getTime())).toBe(true);
    }));

  it('gives a finding a ticket, a deadline and a place in routing, with no owner or workspace', () =>
    withRuntimeTestDb(async (db, owner) => {
      await watch(db);
      stub = { accepts: GOOD, mode: 'ok', private: false, config: false };
      await run(db, DAY_ONE);
      // The ticket every finding gets: active, due by the severity policy, owned by nobody.
      const tickets = await owner<
        {
          rule_id: string;
          active: boolean;
          owner: string | null;
          due_at: Date | null;
          days: number | null;
        }[]
      >`
        select f.rule_id, t.active, t.owner_account_id as owner, t.due_at,
          (select case f.severity when 'critical' then p.critical when 'high' then p.high
                    when 'medium' then p.medium when 'low' then p.low end
           from workflow_policy p where p.singleton) as days
        from workflow_tickets t join findings f on f.id = t.id
        where t.kind = 'finding' order by f.rule_id`;
      expect(tickets.map((t) => [t.rule_id, t.active, t.owner])).toEqual([
        ['dependabot:config_parses', true, null],
        ['github:visibility', true, null],
      ]);
      for (const ticket of tickets)
        expect(ticket.due_at?.getTime() ?? null, ticket.rule_id).toBe(
          ticket.days === null ? null : DAY_ONE.getTime() + ticket.days * 24 * 3_600_000
        );
      // What a routing rule matches on: the source, the rule and the repository.
      const matches = await owner`
        select source, rule_id, asset_kind, root_key from workflow_matches
        where kind = 'finding' order by rule_id`;
      expect(matches.map((m) => ({ ...m }))).toEqual([
        {
          source: 'posture',
          rule_id: 'dependabot:config_parses',
          asset_kind: 'repo',
          root_key: 'repo:acme.example',
        },
        {
          source: 'posture',
          rule_id: 'github:visibility',
          asset_kind: 'repo',
          root_key: 'repo:acme.example',
        },
      ]);
      // No report receipt stands behind it, so no workspace or service view counts it. It is
      // about the repository as a whole and carries no file path that could place it in one.
      const receipts = await owner`
        select 1 from intake_entries e join findings f on f.id = e.finding_id`;
      expect(receipts).toHaveLength(0);
      const located = await owner<{ location: Record<string, unknown> }[]>`
        select location from findings order by rule_id`;
      expect(located.map((row) => Object.keys(row.location))).toEqual([
        ['repository'],
        ['repository'],
      ]);
    }));

  it('closes only its own finding when the condition is gone, and reopens it if it returns', () =>
    withRuntimeTestDb(async (db, owner) => {
      await watch(db);
      stub = { accepts: GOOD, mode: 'ok', private: false, config: false };
      await run(db, DAY_ONE);
      const [asset] = await owner<{ id: string }[]>`
        select id from assets where key = 'repo:acme.example'`;
      if (asset === undefined) throw new Error('the repository asset is missing');
      // The same rule name filed by another source (a CI report, say), another posture rule on
      // the repository, and the same rule on another repository: none is the engine's to close.
      const [other] = await owner<{ id: string }[]>`
        insert into assets (kind, key, name, first_seen_at, last_seen_at)
        values ('repo', 'repo:lantern/shop', 'lantern/shop', ${DAY_ONE}, ${DAY_ONE}) returning id`;
      if (other === undefined) throw new Error('the other asset was not made');
      // And the engine's own rule names on this repository under another fingerprint: what a
      // person filed by hand with an anchor, before those names were kept for the scanner.
      for (const [assetId, source, rule, mark] of [
        [asset.id, 'scanner', 'github:visibility', 'a'],
        [asset.id, 'posture', 'inventory:not_parsed', 'b'],
        [other.id, 'posture', 'github:visibility', 'c'],
        [asset.id, 'posture', 'github:visibility', 'd'],
        [asset.id, 'posture', 'dependabot:config_parses', 'e'],
      ] as const)
        await owner`
          insert into findings (asset_id, fingerprint, source, rule_id, title, severity,
                                first_seen_at, last_seen_at)
          values (${assetId}, ${mark.repeat(64)}, ${source}, ${rule}, 'Not the engine''s', 'low',
                  ${DAY_ONE}, ${DAY_ONE})`;

      stub = { ...stub, private: true, config: true };
      const fixed = await run(db, DAY_TWO);
      expect(fixed).toMatchObject({ findings_closed: 2, findings_created: 0 });
      expect((await brief(db)).sort()).toEqual([
        'posture dependabot:config_parses fixed',
        'posture dependabot:config_parses open',
        'posture github:visibility fixed',
        'posture github:visibility open',
        'posture github:visibility open',
        'posture inventory:not_parsed open',
        'scanner github:visibility open',
      ]);
      // What closed is the engine's own, by its fingerprint; the two filed by hand stayed open.
      const closed = (await findings(db)).filter((f) => f.status === 'fixed');
      expect(closed.map((f) => f.fingerprint).sort()).toEqual(
        [
          expected('dependabot:config_parses', 'repo:acme.example'),
          expected('github:visibility', 'repo:acme.example'),
        ].sort()
      );
      const notes = await owner<{ author_kind: string; body: string }[]>`
        select c.author_kind, c.body from finding_comments c join findings f on f.id = c.finding_id
        where f.rule_id = 'github:visibility' and f.status = 'fixed'`;
      expect(notes).toEqual([
        {
          author_kind: 'system',
          body: 'fixed - Closed as fixed by the scanner: the GitHub settings check passed.',
        },
      ]);

      // The condition returns: the same finding reopens under the same fingerprint.
      stub = { ...stub, private: false };
      expect(await run(db, DAY_THREE)).toMatchObject({ findings_created: 0 });
      const byHand = new Set(['d'.repeat(64), 'e'.repeat(64)]);
      const back = (await findings(db)).filter(
        (f) =>
          f.asset_key === 'repo:acme.example' &&
          f.source === 'posture' &&
          !byHand.has(f.fingerprint)
      );
      expect(back.map((f) => `${f.rule_id} ${f.status}`)).toEqual([
        'dependabot:config_parses fixed',
        'github:visibility open',
        'inventory:not_parsed open',
      ]);
      expect(back[1]?.fingerprint).toBe(expected('github:visibility', 'repo:acme.example'));
      expect(back[1]?.first_seen_at.getTime()).toBe(DAY_ONE.getTime());
    }));

  it.each(['triaged', 'false_positive', 'accepted_risk'] as const)(
    'leaves a finding a person marked %s exactly as they left it',
    (decision) =>
      withRuntimeTestDb(async (db, owner) => {
        await watch(db);
        stub = { accepts: GOOD, mode: 'ok', private: false, config: false };
        await run(db, DAY_ONE);
        await owner`
          update findings set status = ${decision},
            resolved_at = ${decision === 'false_positive' ? DAY_ONE : null},
            suppressed_reason = ${decision === 'false_positive' ? 'A public repository by design.' : null},
            false_positive_severity = case when ${decision === 'false_positive'} then severity end
          where rule_id = 'github:visibility'`;
        // Seen again while it still fails: the decision stays.
        await run(db, DAY_TWO);
        expect(await brief(db), decision).toEqual([
          'posture dependabot:config_parses open',
          `posture github:visibility ${decision}`,
        ]);
        // The check passes: the engine closes its open finding and leaves the person's alone.
        stub = { ...stub, private: true, config: true };
        expect(await run(db, DAY_THREE), decision).toMatchObject({ findings_closed: 1 });
        expect(await brief(db), decision).toEqual([
          'posture dependabot:config_parses fixed',
          `posture github:visibility ${decision}`,
        ]);
        const kept = await owner<{ suppressed_reason: string | null }[]>`
          select suppressed_reason from findings where rule_id = 'github:visibility'`;
        expect(kept[0]?.suppressed_reason ?? null, decision).toBe(
          decision === 'false_positive' ? 'A public repository by design.' : null
        );
      })
  );

  it('files and closes nothing when GitHub refuses the token, a permission or the rate', () =>
    withRuntimeTestDb(async (db) => {
      await watch(db);
      stub = { accepts: GOOD, mode: 'ok', private: false, config: false };
      await run(db, DAY_ONE);
      const before = await findings(db);
      const all = DEPENDABOT_CHECKS.length;
      for (const refusal of [
        { accepts: ROTATED, mode: 'ok' },
        { accepts: GOOD, mode: 'rate_limited' },
        { accepts: GOOD, mode: 'no_permission' },
      ] as const) {
        // The repository would pass now, were it readable.
        stub = { ...refusal, private: true, config: true };
        const result = await run(db, DAY_TWO);
        expect(result, refusal.mode).toMatchObject({
          checks_passed: 0,
          checks_failed: 0,
          checks_not_run: all,
          settings_not_run: GITHUB_SETTINGS_CHECKS.length,
          findings_created: 0,
          findings_closed: 0,
        });
        expect(JSON.stringify(result)).not.toContain(GOOD);
        expect(await findings(db), refusal.mode).toEqual(before);
      }
    }));

  it('reads the token when each job starts, sends it only as a header, and fails closed', () =>
    withRuntimeTestDb(async (db) => {
      await watch(db);
      stub = { accepts: GOOD, mode: 'ok', private: false, config: false };
      let current = GOOD;
      let reads = 0;
      const token = (): Promise<string | undefined> => {
        reads += 1;
        return Promise.resolve(current);
      };
      seenAuth.length = 0;
      await run(db, DAY_ONE, token);
      expect(reads).toBe(1);
      expect(seenAuth.length).toBeGreaterThan(0);
      expect(seenAuth.every((header) => header === `Bearer ${GOOD}`)).toBe(true);
      // The operator rotates the file: the next job sends the new value with no restart.
      current = ROTATED;
      stub = { ...stub, accepts: ROTATED };
      seenAuth.length = 0;
      expect(await run(db, DAY_TWO, token)).toMatchObject({ findings_created: 0 });
      expect(reads).toBe(2);
      expect(seenAuth.every((header) => header === `Bearer ${ROTATED}`)).toBe(true);

      // No token at all: nothing is asked.
      seenAuth.length = 0;
      const none = await run(db, DAY_THREE, () => Promise.resolve(undefined));
      expect(none).toMatchObject({ checks_not_run: DEPENDABOT_CHECKS.length });
      expect(seenAuth).toEqual([]);

      // A token file that cannot be used fails the job with a fixed message and asks nothing.
      const before = await findings(db);
      await expect(
        run(db, DAY_THREE, () => Promise.reject(new TokenUnavailable()))
      ).rejects.toThrow('the scanner token file could not be used');
      expect(seenAuth).toEqual([]);
      expect(await findings(db)).toEqual(before);
    }));

  it('does not run the two advisory cross-checks, and leaves their earlier findings open', () =>
    withRuntimeTestDb(async (db, owner) => {
      await watch(db);
      stub = { accepts: GOOD, mode: 'ok', private: true, config: true };
      await run(db, DAY_ONE);
      const [asset] = await owner<{ id: string }[]>`
        select id from assets where key = 'repo:acme.example'`;
      if (asset === undefined) throw new Error('the repository asset is missing');
      // As the first build filed them.
      for (const rule of ['dependabot:alerts_not_matched', 'dependabot:matches_not_alerted'])
        await owner`
          insert into findings (asset_id, fingerprint, source, rule_id, title, severity,
                                first_seen_at, last_seen_at)
          values (${asset.id}, ${expected(rule, 'repo:acme.example')}, 'posture', ${rule},
                  'From the first build', 'medium', ${DAY_ONE}, ${DAY_ONE})`;
      const result = await run(db, DAY_TWO);
      expect(result).toMatchObject({
        not_run_alerts_not_matched: 1,
        not_run_matches_not_alerted: 1,
        findings_closed: 0,
        not_run_reasons: {
          alerts_not_matched: 'the desk does not match advisories yet',
          matches_not_alerted: 'the desk does not match advisories yet',
        },
      });
      expect(await brief(db)).toEqual([
        'posture dependabot:alerts_not_matched open',
        'posture dependabot:matches_not_alerted open',
      ]);
    }));
});

import { execFile } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { mkdtemp, open, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { authenticateToken, invoke } from '@panoptes/capabilities';
import { assignmentSchema, casePrompt, type CaseEvidence } from '@panoptes/core';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { expect, it, describe, vi } from 'vitest';
import { z } from 'zod';
import {
  call,
  defaultUsage,
  demoBrief,
  demoDraft,
  human,
  pairFixture,
  seedCase,
} from '../e2e/investigator-fixture.js';
import { startServer } from '../apps/api/src/server.js';
import { canStart, codexEnvironment, remainingPercent } from './codex-client.js';
import { investigatorOrigins, promptFor, readTranscript, serviceOrigin } from './investigator.js';
import { createGrant, devicePath, pairComputer } from './pair-computer.js';

async function readFileAndMode(filePath: string): Promise<{ mode: number; text: string }> {
  const handle = await open(filePath, 'r');
  try {
    const info = await handle.stat();
    const text = await handle.readFile('utf8');
    return { mode: info.mode, text };
  } finally {
    await handle.close();
  }
}

const now = new Date('2026-09-17T10:10:00Z');
const plus = (minutes: number) => new Date(now.getTime() + 60_000 * minutes);
const account = async (db: Sql) => {
  const [row] =
    await db`insert into accounts(email,display_name,role) values(${randomUUID() + '@example.test'},'Example','member') returning id`;
  return z.guid().parse(row?.id);
};
const error = (code: string) => ({ code });
describe('personal Codex integration', () => {
  it('only submits approved fields and never passes service credentials or arbitrary environment variables to the CLI', () => {
    const e: CaseEvidence = {
      severity: 'high',
      alerts: 3,
      events: 151,
      truncated: true,
      signals: [{ minute: 2, action: 'export', actor: 'admin', outcome: 'success', count: 98 }],
    };
    expect(promptFor).toBe(casePrompt);
    const prompt = promptFor(e);
    for (const s of ['"alerts"', '"severity"', '"action"', '"minute"', '"actor"', '"outcome"'])
      expect(prompt).toContain(s);
    for (const s of ['"events"', '"count"', '"truncated"', '"identities"'])
      expect(prompt).not.toContain(s);
    expect(() => promptFor({ ...e, ...{ ip: '192.0.2.1' } })).toThrow();
    expect(
      codexEnvironment({
        PATH: '/bin',
        OPENAI_API_KEY: 'omitted',
        DATABASE_URL: 'omitted',
        PANOPTES_TOKEN: 'omitted',
        PANOPTES_INVESTIGATOR_BROWSER_ORIGIN: 'omitted',
      })
    ).toEqual({ PATH: '/bin' });
  });
  it('accepts only a fixed origin and stores each computer grant separately', () => {
    expect(serviceOrigin('https://example.test/')).toBe('https://example.test');
    expect(serviceOrigin('http://127.0.0.1:8000')).toBe('http://127.0.0.1:8000');
    for (const url of [
      'http://outside.test',
      'https://a@outside.test',
      'https://outside.test/path',
      'https://outside.test?q=1',
      'https://outside.test#x',
    ])
      expect(() => serviceOrigin(url)).toThrow();
    expect(devicePath('https://one.test')).not.toBe(devicePath('https://two.test'));
  });
  it('requires both exact origins for a forwarded API and scopes the device file to the pair', () => {
    const api = 'http://127.0.0.1:58081';
    const browser = 'https://desk.example.test';
    const split = (service: string | undefined, site: string) =>
      investigatorOrigins({
        PANOPTES_INVESTIGATOR_ORIGIN: service,
        PANOPTES_INVESTIGATOR_BROWSER_ORIGIN: site,
      });
    expect(investigatorOrigins({})).toEqual({
      api: 'http://127.0.0.1:58080',
      browser: 'http://127.0.0.1:58080',
    });
    const legacy = investigatorOrigins({ PANOPTES_INVESTIGATOR_ORIGIN: browser + '/' });
    expect(legacy).toEqual({ api: browser, browser });
    expect(devicePath(legacy)).toBe(devicePath(browser));
    const target = split(api, browser);
    expect(target).toEqual({ api, browser });
    expect(
      new Set([
        devicePath(api),
        devicePath(browser),
        devicePath(target),
        devicePath(split(api, browser + ':8443')),
        devicePath(split('http://127.0.0.1:58428', browser)),
      ]).size
    ).toBe(5);
    for (const service of [
      undefined,
      '',
      'http://127.0.0.1',
      'http://127.0.0.1:0',
      'http://127.0.0.1:80',
      'http://127.0.0.1:65536',
      'http://127.0.0.1:05000',
      'http://127.1:58080',
      'http://localhost:58080',
      'http://[::1]:58080',
      'http://desk.test:58080',
      browser,
      api + '/path',
      api + '#',
    ])
      expect(() => split(service, browser)).toThrow();
    for (const site of [
      '',
      api,
      'http://desk.test',
      'https://user@desk.test',
      'https://desk.test:0',
      browser + '/path',
      browser + '/',
      browser + '/..',
      browser + '?q=1',
      browser + '#fragment',
      browser + '?',
      browser + '#',
      browser + ':443',
      browser + '\n',
    ])
      expect(() => split(api, site)).toThrow();
  });
  it('requires completed structured transcripts with no tool activity', () => {
    const message = JSON.stringify({
      type: 'item.completed',
      item: { type: 'agent_message', text: JSON.stringify(demoBrief) },
    });
    const usage = JSON.stringify({
      type: 'turn.completed',
      usage: { input_tokens: 123, output_tokens: 12 },
    });
    const start = [
      JSON.stringify({ type: 'thread.started' }),
      JSON.stringify({ type: 'turn.started' }),
    ];
    const plain = (...rows: string[]) => [...start, ...rows].join('\n');
    expect(readTranscript(plain(message, usage))).toMatchObject({
      input_tokens: 123,
      brief: demoBrief,
    });
    for (const invalid of [
      '',
      '[]',
      [message, message, usage].join('\n'),
      [message, usage, usage].join('\n'),
      [usage, message].join('\n'),
      ['{"type":"unexpected"}', message, usage].join('\n'),
      ['{"type":"item.started","item":{"type":"web_search"}}', message, usage].join('\n'),
      ['{"type":"item.completed","item":{"type":"mcp_tool_call"}}', message, usage].join('\n'),
      [message, usage.replace('123', '100000001')].join('\n'),
      message,
      usage,
      '{"type":"error"}',
      '{"type":"item.completed","item":{"type":"command_execution"}}\n' + message + '\n' + usage,
    ])
      expect(() => readTranscript(plain(invalid))).toThrow();
    expect(() => readTranscript(plain(message, usage), 1)).toThrow('invalid');
    expect(() => readTranscript('syntheticfailure')).toThrow(/^invalid$/);
  });
  it('uses the strictest applicable Codex allowance on a paired computer', () => {
    const standard = { primary: { usedPercent: 65 } };
    const metered = { primary: { usedPercent: 99 } };
    const quota = (codex: unknown, rateLimits: unknown = standard) =>
      remainingPercent({ rateLimits, rateLimitsByLimitId: { codex } });
    expect(quota(metered)).toBe(1);
    expect(canStart(25, quota(metered))).toBe(false);
    expect(quota(standard, metered)).toBe(1);
    expect(quota({ ...standard, secondary: { usedPercent: 88 } })).toBe(12);
    expect(quota({ ...metered, ordinaryUsageAllowed: false })).toBe(0);
    expect(quota({ ...metered, ordinaryUsageAllowed: null })).toBeNull();
    expect(quota({ ...standard, spendControlReached: true })).toBe(0);
    expect(quota({ ...standard, rateLimitReachedType: 'usage' })).toBe(0);
    expect(quota({ primary: null })).toBeNull();
    expect(quota(metered, { ...standard, limitId: 'other' })).toBe(1);
    expect(remainingPercent({ rateLimitsByLimitId: { codex: standard } })).toBe(35);
    expect(
      remainingPercent({ rateLimits: standard, rateLimitsByLimitId: { other: metered } })
    ).toBe(35);
    expect(() => quota({ primary: { usedPercent: -1 } })).toThrow();
    expect(() => quota({ ...metered, limitId: 'other' })).toThrow();
  });
  it('guards both plan windows without transmitting plan usage and stops on unavailable limits', () => {
    const limits = { primary: { usedPercent: 22 }, secondary: { usedPercent: 75 } };
    expect(remainingPercent({ rateLimits: limits })).toBe(25);
    expect(remainingPercent({ rateLimits: limits, ordinaryUsageAllowed: false })).toBe(0);
    expect(remainingPercent({ rateLimits: limits, ordinaryUsageAllowed: null })).toBeNull();
    expect(remainingPercent({ rateLimits: limits, ordinaryUsageAllowed: true })).toBe(25);
    expect(remainingPercent({ rateLimits: { ...limits, secondary: null } })).toBe(78);
    expect(remainingPercent({ rateLimits: { ...limits, rateLimitReachedType: 'usage' } })).toBe(0);
    expect(remainingPercent({ rateLimits: { ...limits, spendControlReached: true } })).toBe(0);
    expect(remainingPercent({ rateLimits: { ...limits, ordinaryUsageAllowed: false } })).toBe(0);
    expect(remainingPercent({ rateLimits: { ...limits, ordinaryUsageAllowed: null } })).toBeNull();
    expect(remainingPercent({ rateLimits: { ...limits, ordinaryUsageAllowed: true } })).toBe(25);
    expect(remainingPercent({ rateLimits: { primary: null } })).toBeNull();
    expect(remainingPercent({ rateLimits: { ...limits, limitId: 'other' } })).toBeNull();
    expect(canStart(25, 26)).toBe(true);
    for (const remaining of [25, 1, 0, null]) expect(canStart(25, remaining)).toBe(false);
    expect(canStart(0, 0)).toBe(false);
  });
  it('requires separate consent after both first pairing and replacing an enabled computer', () =>
    withRuntimeTestDb(async (db) => {
      const id = await account(db);
      const member = human(id);
      let revision = 0;
      for (const previous of [false, true]) {
        const { secret, prefix, fingerprint, code } = createGrant();
        const pair = { prefix, fingerprint, pairing_code: code };
        const request = { ...defaultUsage, revision, pair };
        await expect(call(db, member, 'configure', request, now)).rejects.toMatchObject(
          error('invalid_input')
        );
        expect(await call(db, member, 'limits', {}, now)).toMatchObject({
          revision,
          linked: previous,
          enabled: previous,
        });
        await expect(authenticateToken(db, secret, now)).rejects.toMatchObject(
          error('unauthenticated')
        );
        await call(db, member, 'configure', { ...request, enabled: false }, now);
        revision++;
        const actor = await authenticateToken(db, secret, now);
        expect(await call(db, actor, 'sync', { state: 'online' }, now)).toMatchObject({
          revision,
          available: false,
        });
        expect(await call(db, member, 'limits', {}, now)).toMatchObject({
          revision,
          linked: true,
          enabled: false,
          attempts: 0,
        });
        await call(db, member, 'configure', { ...defaultUsage, revision }, now);
        revision++;
        expect(await call(db, actor, 'sync', { state: 'online' }, now)).toMatchObject({
          revision,
          available: true,
        });
      }
    }));
  it('pairs by device, guards settings with versions, tracks personal limits and revokes on disconnect', () =>
    withRuntimeTestDb(async (db) => {
      const id = await account(db);
      const member = human(id);
      expect(await call(db, member, 'limits', {}, now)).toMatchObject({
        linked: false,
        attempts: 0,
        enabled: false,
      });
      const { prefix, fingerprint, code } = createGrant();
      for (const change of [
        { attempt_limit: 101 },
        { attempt_limit: 0 },
        { reserve_percent: 96 },
        {
          enabled: false,
          pair: { prefix, fingerprint, pairing_code: code === 'FFFFFF' ? '000000' : 'FFFFFF' },
        },
      ]) {
        await expect(
          call(db, member, 'configure', { ...defaultUsage, ...change }, now)
        ).rejects.toMatchObject(error('invalid_input'));
      }
      const { secret, actor, revision } = await pairFixture(db, id, now);
      await expect(call(db, member, 'configure', defaultUsage, now)).rejects.toMatchObject(
        error('conflict')
      );
      await expect(call(db, actor, 'limits', {}, now)).rejects.toMatchObject(error('forbidden'));
      await expect(call(db, actor, 'configure', defaultUsage, now)).rejects.toMatchObject(
        error('forbidden')
      );
      await expect(call(db, actor, 'list', {}, now)).rejects.toMatchObject(error('forbidden'));
      expect(await call(db, actor, 'sync', { state: 'online' }, now)).toMatchObject({
        revision,
        reserve_percent: 25,
        available: true,
      });
      expect(await call(db, member, 'limits', {}, now)).toMatchObject({
        linked: true,
        runner_state: 'online',
      });
      expect(await call(db, member, 'limits', {}, plus(4))).toMatchObject({
        linked: true,
        runner_state: null,
      });
      await call(db, member, 'configure', { ...defaultUsage, revision, enabled: false }, plus(4));
      expect(await call(db, actor, 'sync', { state: 'online' }, plus(4))).toMatchObject({
        available: false,
      });
      await call(
        db,
        member,
        'configure',
        { ...defaultUsage, revision: revision + 1, enabled: false, disconnect: true },
        plus(4)
      );
      await expect(authenticateToken(db, secret, plus(4))).rejects.toMatchObject(
        error('unauthenticated')
      );
      await expect(call(db, actor, 'sync', { state: 'online' }, plus(4))).rejects.toMatchObject(
        error('forbidden')
      );
    }));
  it('serializes the per-account daily cap across concurrent runners and replacement computers', () =>
    withRuntimeTestDb(async (db) => {
      const id = await account(db);
      const other = await account(db);
      const { actor, secret, revision } = await pairFixture(db, id, now, { attempt_limit: 1 });
      for (let i = 0; i < 3; i++) await seedCase(db, 'Example ' + i, now);
      const results = await Promise.all([
        call(db, actor, 'take', { revision }, now),
        call(db, actor, 'take', { revision }, now),
      ]);
      expect(results.filter(Boolean)).toHaveLength(1);
      expect(await call(db, human(id), 'limits', {}, now)).toMatchObject({
        pending: true,
        attempts: 1,
      });
      const replacement = await pairFixture(db, id, now, { attempt_limit: 1, revision });
      await expect(authenticateToken(db, secret, now)).rejects.toMatchObject(
        error('unauthenticated')
      );
      expect(
        await call(db, replacement.actor, 'take', { revision: replacement.revision }, now)
      ).toBeNull();
      const second = await pairFixture(db, other, now);
      expect(await call(db, second.actor, 'take', { revision: second.revision }, now)).toBeTruthy();
      expect(await call(db, replacement.actor, 'take', { revision }, plus(1440))).toBeNull();
      expect(
        await call(db, replacement.actor, 'take', { revision: replacement.revision }, plus(1440))
      ).toBeTruthy();
    }));
  it('prepares a case draft, checks citations and permissions, then accepts once without closing the case', () =>
    withRuntimeTestDb(async (db) => {
      const id = await account(db);
      const member = human(id);
      const { actor, revision } = await pairFixture(db, id, now);
      const caseId = await seedCase(db, 'Private review title', now);
      const task = assignmentSchema.parse(await call(db, actor, 'take', { revision }, now));
      const text = promptFor(task.evidence);
      expect(text).toContain('Private review title');
      for (const s of ['do-not-forward', '192.0.2.7', 'Private example', '"US"', caseId, task.id])
        expect(text).not.toContain(s);
      expect(task.evidence.signals.map((x) => x.minute)).toEqual([0, 3]);
      const other = await pairFixture(db, await account(db), now);
      await expect(
        call(db, other.actor, 'finish', { id: task.id, brief: demoBrief }, now)
      ).rejects.toMatchObject(error('conflict'));
      for (const evidence of [[3], [1, 1]])
        await expect(
          call(db, actor, 'finish', { id: task.id, brief: { ...demoBrief, evidence } }, now)
        ).rejects.toMatchObject(error('invalid_input'));
      const input = { id: task.id, decision: 'accepted' };
      expect(
        await call(
          db,
          actor,
          'finish',
          {
            id: task.id,
            brief: { ...demoBrief, verdict: 'benign' },
            input_tokens: 50,
            output_tokens: 20,
          },
          now
        )
      ).toEqual({ outcome: 'draft' });
      await expect(call(db, actor, 'review', input, now)).rejects.toMatchObject(error('forbidden'));
      expect(await call(db, member, 'list', { waiting: true }, now)).toMatchObject({
        items: [
          {
            outcome: 'draft',
            title: { text: 'Private review title' },
            brief: { summary: { untrusted: true } },
          },
        ],
      });
      expect(await call(db, member, 'limits', {}, now)).toMatchObject({
        tokens: 70,
        pending: false,
      });
      expect(await call(db, member, 'review', input, now)).toEqual({ outcome: 'accepted' });
      await expect(call(db, member, 'review', input, now)).rejects.toMatchObject(error('conflict'));
      expect((await db`select status,verdict from cases where id=${caseId}`)[0]).toEqual({
        status: 'open',
        verdict: 'benign',
      });
      expect(await db`select id from case_notes`).toHaveLength(1);
      const log = JSON.stringify(
        await db`select args from audit_log where capability='investigator.finish'`
      );
      expect(log).not.toContain(demoBrief.summary);
    }));
  it('invalidates changed evidence before submission and before acceptance, and does not alter a dismissed case', () =>
    withRuntimeTestDb(async (db) => {
      const id = await account(db);
      const { actor, revision } = await pairFixture(db, id, now);
      const member = human(id);
      const caseId = await seedCase(db, 'Example', now);
      const task = assignmentSchema.parse(await call(db, actor, 'take', { revision }, now));
      await db`update cases set severity='critical' where id=${caseId}`;
      expect(await call(db, actor, 'finish', { id: task.id, brief: demoBrief }, now)).toEqual({
        outcome: 'stale',
      });
      const next = await demoDraft(db, actor, revision, plus(1));
      await db`update alerts set event_count=3 where case_id=${caseId}`;
      expect(
        await call(db, member, 'review', { id: next.id, decision: 'accepted' }, plus(1))
      ).toEqual({ outcome: 'stale' });
      expect(await call(db, member, 'request', { case_id: caseId }, now)).toEqual({ queued: true });
      expect(await call(db, member, 'request', { case_id: caseId }, now)).toEqual({
        queued: false,
      });
      const last = await demoDraft(db, actor, revision, plus(2));
      expect(
        await call(db, member, 'review', { id: last.id, decision: 'dismissed' }, plus(2))
      ).toEqual({ outcome: 'dismissed' });
      expect(await db`select id from case_notes`).toHaveLength(0);
      await db`update cases set status='closed',closed_at=${now} where id=${caseId}`;
      await expect(call(db, member, 'request', { case_id: caseId }, now)).rejects.toMatchObject(
        error('conflict')
      );
    }));
  it('handles interrupted attempts and backs off until an analyst explicitly resumes an exhausted case', () =>
    withRuntimeTestDb(async (db) => {
      const id = await account(db);
      const { actor, revision } = await pairFixture(db, id, now);
      const caseId = await seedCase(db, 'Example', now);
      const take = (minutes: number) => call(db, actor, 'take', { revision }, plus(minutes));
      const first = assignmentSchema.parse(await take(0));
      await expect(
        call(db, actor, 'finish', { id: first.id, failure: 'timeout' }, plus(5))
      ).rejects.toMatchObject(error('conflict'));
      for (const minute of [5, 11]) {
        const task = assignmentSchema.parse(await take(minute));
        expect(
          await call(db, actor, 'finish', { id: task.id, failure: 'unavailable' }, plus(minute))
        ).toEqual({ outcome: 'failed' });
        expect(await take(minute + 1)).toBeNull();
      }
      expect(await take(18)).toBeNull();
      await call(db, human(id), 'request', { case_id: caseId }, plus(18));
      expect(await take(19)).toBeTruthy();
    }));
  it('rejects manual grants and non-interactive review even for administrative clients', () =>
    withRuntimeTestDb(async (db) => {
      const id = await account(db);
      const actor = { kind: 'account', id, scopes: ['admin'] } as const;
      await expect(
        invoke({ db, actor: { ...actor, scopes: ['admin'] }, now: () => now }, 'tokens.create', {
          name: 'Not paired',
          scopes: ['investigate'],
          expires_in_days: 1,
        })
      ).rejects.toMatchObject(error('invalid_input'));
      await expect(
        call(
          db,
          {
            kind: 'token',
            scopes: ['admin'],
            id: randomUUID(),
            ownerAccountId: id,
            prefix: '00000000',
          },
          'review',
          { id: randomUUID(), decision: 'accepted' },
          now
        )
      ).rejects.toMatchObject(error('forbidden'));
    }));
});

// This executable is the only "codex" on the child process PATH. Its output
// records a count and a boolean only. No case data or login is written out.
const localProvider = `#!${process.execPath}
const fs = require('node:fs');
const path = require('node:path');
const dir = path.dirname(process.argv[1]);
const args = process.argv.slice(2);
const mode = fs.readFileSync(path.join(dir,'mode'),'utf8');
if(process.env.DATABASE_URL || process.env.OPENAI_API_KEY || process.env.PANOPTES_INVESTIGATOR_DIR ||
  process.env.PANOPTES_INVESTIGATOR_ORIGIN || process.env.PANOPTES_INVESTIGATOR_BROWSER_ORIGIN || process.env.PANOPTES_TOKEN) process.exit(2);
if(args.join(' ')==='login status'){
  console.log(mode==='no-login' ? 'Disconnected' : 'Logged in using ChatGPT');
} else if(args[0]==='app-server'){
  const input=require('node:readline').createInterface({input:process.stdin});
  input.on('line', line=>{
    const request=JSON.parse(line);
    if(request.method==='initialize') console.log(JSON.stringify({id:0,result:{}}));
    else if(request.method==='account/rateLimits/read'){
      const primary=mode==='unknown'?null:{usedPercent:mode==='reserve'?75:20};
      const rateLimitsByLimitId=mode==='metered'?{codex:{primary:{usedPercent:99}}}:undefined;
      console.log(JSON.stringify({id:1,result:{rateLimits:{primary},rateLimitsByLimitId}}));
    } else if(request.method!=='initialized') process.exit(2);
  });
} else if(args[0]==='exec'){
  const required=['--ignore-user-config','--ephemeral','--json','--skip-git-repo-check',
    'forced_login_method="chatgpt"','approval_policy="never"','web_search="disabled"','project_doc_max_bytes=0',
    'history.persistence="none"','otel.log_user_prompt=false','analytics.enabled=false'];
  const disabled=['shell_tool','unified_exec','multi_agent','apps','skill_search','computer_use',
    'browser_use','browser_use_external','in_app_browser','image_generation','view_image','plugins',
    'hooks','skill_mcp_dependency_install','code_mode_host','shell_snapshot','workspace_dependencies'];
  const schema=args[args.indexOf('--output-schema')+1];
  const isolated=required.every(item=>args.includes(item)) &&
    disabled.every(item=>args[args.indexOf(item)-1]==='--disable') &&
    args[args.indexOf('--sandbox')+1]==='read-only' && args.at(-1)==='-' &&
    fs.readdirSync('.').join(',')==='brief.json' && (fs.statSync(schema).mode & 0o077)===0;
  const prompt=fs.readFileSync(0,'utf8');
  const visible=['Shift export. [redacted]','Sam Example','shift lead','shop.checkout',
    'Escalated during shift.','Check the rota.', 'Sign-in pattern','sign_in_failed','"count":',
    '"omissions":','"actor_ref":','"service_ref":','"untrusted":true','"truncated":'];
  const withheld=['privatefixture','other case note','do-not-forward','Private example','192.0.2.7',
    'PANOPTES_','panoptes_','example.invalid','reserve_percent','input_tokens','output_tokens','"id":'];
  const safe = isolated && visible.every(value=>prompt.includes(value))
    && !withheld.some(value=>prompt.includes(value));
  fs.appendFileSync(path.join(dir,'dispatches'),safe?'ok':'unexpected');
  const brief={summary:'The shift export was noted. Token: privatefixture',
    rationale:'Check who was on duty.', verdict:'needs_more_data',next_step:'ask_owner',evidence:[1]};
  console.log(JSON.stringify({type:'thread.started'}));
  console.log(JSON.stringify({type:'turn.started'}));
  console.log(JSON.stringify({type:'item.completed',item:{type:'agent_message',text:JSON.stringify(brief)}}));
  console.log(JSON.stringify({type:'turn.completed',usage:{input_tokens:20,output_tokens:12}}));
} else process.exit(2);
`;

it('pairs through the HTTPS desk, returns to that desk and resumes only on the same private forward', () =>
  withRuntimeTestDb(async (db) => {
    const id = await account(db);
    const directory = await mkdtemp(join(tmpdir(), 'forwarded-investigator-'));
    const server = await startServer({
      clientsOnly: { browserOrigin: 'https://desk.example.test' },
      db,
      hostname: '127.0.0.1',
      port: 0,
      now: () => now,
      log: () => {},
    });
    const api = 'http://127.0.0.1:' + server.port;
    const browser = 'https://desk.example.test';
    const target = { api, browser };
    const output = vi.spyOn(console, 'log').mockImplementation(() => {});
    try {
      const confirm = async (address: string, approved: boolean) => {
        const url = new URL(address);
        expect(url.origin).toBe(browser);
        expect(url.pathname).toBe('/investigations');
        expect(url.search).toBe('');
        const match = /^#connect=([a-f0-9]{64})\.([A-Za-z0-9]{8})\.(\d{4,5})$/.exec(url.hash);
        if (!match?.[1] || !match[2] || !match[3]) throw new Error('Invalid public pairing data');
        const fingerprint = match[1];
        if (approved) {
          const code = createHash('sha256')
            .update(fingerprint)
            .digest('hex')
            .slice(0, 6)
            .toUpperCase();
          await call(
            db,
            human(id),
            'configure',
            {
              ...defaultUsage,
              enabled: false,
              pair: { fingerprint, prefix: match[2], pairing_code: code },
            },
            now
          );
        }
        const response = await fetch('http://127.0.0.1:' + match[3] + '/connected/' + fingerprint, {
          redirect: 'manual',
          signal: AbortSignal.timeout(5000),
        });
        expect(response.status).toBe(303);
        expect(response.headers.get('location')).toBe(browser + '/investigations');
        expect(response.headers.get('referrer-policy')).toBe('no-referrer');
        await response.body?.cancel();
      };
      const pair = async (approved: boolean) => {
        let callback: Promise<void> | undefined;
        const pairing = pairComputer(
          target,
          AbortSignal.timeout(6000),
          (address) => {
            callback = confirm(address, approved);
            return callback;
          },
          directory
        );
        try {
          return await pairing;
        } finally {
          await callback;
        }
      };
      const file = await pair(true);
      expect(file).toBe(devicePath(target, directory));
      expect((await readFileAndMode(file)).mode & 0o777).toBe(0o600);
      await expect(pair(false)).rejects.toThrow('connection refused');
      expect(await readdir(directory)).toEqual([basename(file)]);
      await writeFile(join(directory, 'codex'), localProvider, { mode: 0o700 });
      await writeFile(join(directory, 'mode'), 'ok');
      await symlink(
        resolve('scripts'),
        join(directory, 'linked'),
        process.platform === 'win32' ? 'junction' : 'dir'
      );
      const run = (script: string, site?: string, option = '--once') =>
        promisify(execFile)(process.execPath, ['--import', 'tsx', script, option], {
          env: {
            PATH: directory,
            HOME: directory,
            CODEX_HOME: directory,
            TMPDIR: directory,
            PANOPTES_INVESTIGATOR_ORIGIN: api,
            PANOPTES_INVESTIGATOR_BROWSER_ORIGIN: site,
            PANOPTES_INVESTIGATOR_DIR: directory,
          },
          timeout: 10000,
        });
      const direct = 'scripts/investigator.ts';
      const linked = join(directory, 'linked', 'investigator.ts');
      await expect(run(direct)).rejects.toMatchObject({ code: 1 });
      await expect(run(direct, 'https://other.example.test', '--watch')).rejects.toMatchObject({
        code: 1,
        stderr: 'No pairing for these addresses. Check both origins or pair with --connect.\n',
      });
      for (const script of [direct, linked])
        expect((await run(script, browser)).stdout).toContain('Drafts paused');
      await server.stop();
      const previous = (await readFileAndMode(file)).text;
      for (const script of [direct, linked])
        await expect(run(script, browser, '--connect')).rejects.toMatchObject({
          code: 1,
          stdout: '',
          stderr:
            'Pairing did not finish. Check the private connection and both addresses, then run pnpm investigator --connect again.\n',
        });
      expect((await readFileAndMode(file)).text === previous).toBe(true);
      expect(await db`select id from investigator_runs`).toHaveLength(0);
    } finally {
      output.mockRestore();
      await server.stop();
      await rm(directory, { recursive: true, force: true });
    }
  }));

it('runs the isolated local CLI against the desk, checks the final attempt and respects pauses between claim and dispatch', () =>
  withRuntimeTestDb(async (db, owner) => {
    const id = await account(db);
    const { secret, revision } = await pairFixture(db, id, now, { attempt_limit: 1 });
    const caseId = await seedCase(db, 'Shift export. Token: privatefixture', now);
    await db`insert into identities(kind,external_id,display_name,role)
      values('user','do-not-forward','Sam Example','shift lead')`;
    await db`insert into case_notes(case_id,author_kind,author_id,body,created_at)
      values(${caseId},'account',${id},'Escalated during shift. https://example.invalid/privatefixture',${now})`;
    await db`insert into case_conclusions(case_id,author_id,signed_at,reviewed_count,assessment,brief)
      values(${caseId},${id},${now},3,'follow_up','Check the rota.')`;
    await db`with activity as (
      insert into events (at,source,actor_kind,action,outcome,ingest_key) values
      (${now},'otlp.shop.checkout','user','export','success',${randomUUID()}) returning id
    ) update cases set evidence=jsonb_build_array(jsonb_build_object('event_id',
      (select id from activity))) where id=${caseId}`;
    await db`with another as (
      insert into cases(title,severity,written_by_kind) values('Other','medium','system') returning id
    ) insert into case_notes(case_id,author_kind,author_id,body)
      select id,'account',${id},'other case note' from another`;

    const directory = await mkdtemp(join(tmpdir(), 'synthetic-investigator-'));
    const server = await startServer({
      db,
      hostname: '127.0.0.1',
      port: 0,
      now: () => now,
      log: () => {},
    });
    const origin = 'http://127.0.0.1:' + server.port;
    try {
      await writeFile(join(directory, 'codex'), localProvider, { mode: 0o700 });
      await writeFile(devicePath(origin, directory), secret, { mode: 0o600 });
      const dispatches = join(directory, 'dispatches');
      await writeFile(dispatches, '', { mode: 0o600 });
      const once = async (mode = 'ok') => {
        await writeFile(join(directory, 'mode'), mode, { mode: 0o600 });
        return promisify(execFile)(
          process.execPath,
          ['--import', 'tsx', 'scripts/investigator.ts', '--once'],
          {
            env: {
              PATH: directory,
              HOME: directory,
              TMPDIR: directory,
              CODEX_HOME: directory,
              DATABASE_URL: 'omitted',
              OPENAI_API_KEY: 'omitted',
              PANOPTES_TOKEN: 'omitted',
              PANOPTES_INVESTIGATOR_ORIGIN: origin,
              PANOPTES_INVESTIGATOR_DIR: directory,
            },
            timeout: 10000,
          }
        );
      };
      const refusal = async (mode = 'ok') => {
        try {
          await once(mode);
        } catch (error) {
          return z
            .object({ code: z.literal(1), stdout: z.string(), stderr: z.string() })
            .parse(error);
        }
        throw new Error('Expected the local runner to stop');
      };
      expect((await refusal('no-login')).stderr).toContain('unavailable');
      for (const mode of ['unknown', 'reserve', 'metered'])
        expect((await once(mode)).stdout).toContain('No draft started');
      expect(await db`select id from investigator_runs`).toHaveLength(0);
      expect(await readFile(dispatches, 'utf8')).toBe('');
      const saved = await once();
      expect(saved.stdout).toContain('Investigation draft');
      expect(saved.stdout + saved.stderr).not.toMatch(/privatefixture|Shift export|do-not-forward/);
      expect(await readFile(dispatches, 'utf8')).toBe('ok');
      expect(
        await db`select input_tokens,output_tokens from investigator_runs where case_id=${caseId}`
      ).toEqual([{ input_tokens: 20, output_tokens: 12 }]);
      const [item] =
        await db`select proposals #>> '{brief,summary}' as summary from analysis_items where subject_id=${caseId}`;
      expect(item?.summary).toBe('The shift export was noted. [redacted]');
      expect((await once()).stdout).toContain('personal limit reached');

      // Change the preference immediately after claiming another case. The
      // disposable database makes this race deterministic without live traffic.
      await call(db, human(id), 'configure', { ...defaultUsage, revision }, now);
      const pausedId = await seedCase(db, 'Pause before dispatch', now);
      await owner`create function pause_after_claim() returns trigger language plpgsql as $$
        begin
          update investigator_preferences set enabled=false,revision=revision+1;
          return new;
        end $$`;
      await owner`create trigger pause_case after insert on investigator_runs
        for each row execute function pause_after_claim()`;
      expect((await refusal()).stderr).toContain('interrupted');
      expect(
        await db`select outcome,failure from investigator_runs where case_id=${pausedId}`
      ).toEqual([{ outcome: 'failed', failure: 'interrupted' }]);
      expect((await once()).stdout).toContain('Drafts paused');
      await call(
        db,
        human(id),
        'configure',
        { ...defaultUsage, revision: revision + 2, enabled: false, disconnect: true },
        now
      );
      expect((await refusal()).stdout).toContain('disconnected');
      expect(await readFile(dispatches, 'utf8')).toBe('ok');
    } finally {
      await server.stop();
      await rm(directory, { recursive: true, force: true });
    }
  }));

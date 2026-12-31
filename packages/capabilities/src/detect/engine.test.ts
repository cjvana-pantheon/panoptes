import { describe, expect, it } from 'vitest';
import { randomUUID } from 'node:crypto';
import { validateRuleDocument } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import { alertsSearch, readCase } from '../cases.js';
import { invokeWith } from '../invoke.js';
import { ctxFor, SYSTEM } from '../test-support.js';
import { platformRules } from './registry.js';
import {
  asEvent,
  targetSubjectKeyOf,
  TRIMMED_CHARACTERS,
  userAgentSubjectKeyOf,
} from './engine.js';
import { readsAddressData, runHunt } from './hunt.js';
import { compileRule, evaluateRule, runRuleTests } from './language.js';
import { addressInBlock, isAddress, isAddressOrBlock, networkOf } from './net.js';
import {
  ensureDetectionRows,
  evaluateNewEvents,
  evaluatePage,
  refreshBaselines,
  rerunDetection,
} from './store.js';

describe('application events', () => {
  it('ships passing positive and ordinary examples for each installed rule', () => {
    const installed = platformRules();
    expect(installed.length).toBe(39);
    expect(new Set(installed.map((r) => r.key)).size).toBe(39);
    for (const rule of installed) {
      const results = runRuleTests(rule.document);
      expect(
        results.every((r) => r.passed),
        rule.key
      ).toBe(true);
      expect(new Set(results.map((r) => r.expect)), rule.key).toEqual(new Set(['fire', 'no_fire']));
    }
  });
  it('rejects executable fields, malformed thresholds and unsupported references', () => {
    const doc = platformRules()[0]?.document;
    for (const override of [
      { url: 'invalid' },
      { sql: 'invalid' },
      { script: 'invalid' },
      { trigger: 'unknown' },
      { match: { threshold: { group_by: ['identity'], count: 1, window: '91d' } } },
      { match: { threshold: { group_by: ['identity'], window: '10m' } } },
      { match: { single: {}, first_seen: { by: 'identity', fields: [{ field: 'country' }] } } },
      { alert: { subject: ['identity'], title: '{details}' } },
      { events: { actions: ['read'], where: [{ field: 'action', equals: 5 }] } },
    ])
      expect(validateRuleDocument({ ...doc, ...override }).ok).toBe(false);
    const check = validateRuleDocument({
      ...doc,
      tests: [],
      events: { actions: ['read'], where: [{ field: 'identity', in_list: 'missing' }] },
    });
    expect(check.ok).toBe(true);
    if (check.ok) expect(compileRule(check.document, { knownLists: new Set() }).ok).toBe(false);
  });
  it('keeps distinct counts and stage order across expired windows and equal timestamps', () => {
    const rule = platformRules().find((r) => r.key === 'role_then_export');
    if (!rule) throw new Error('Missing example rule');
    const sample = asEvent({
      id: '0',
      at: new Date(0),
      action: 'role_change',
      source: 'example',
      outcome: 'success',
      actor_kind: 'user',
      actor_id: 'editor',
      target_kind: null,
      target_id: null,
      ip: null,
      asn: null,
      country: null,
      user_agent: null,
      address_lists: [],
    });
    const rows = Array.from({ length: 20000 }, (_, i) => ({
      ...sample,
      id: String(i + 1),
      at: i * 10,
      action: i === 0 ? 'role_change' : 'export',
      country: i % 2 === 0 ? 'GB' : 'DE',
    }));
    const opts = {
      accepted: new Set(rows.map((r) => r.id)),
      lists: () => false,
      admins: new Set<string>(),
    };
    const ordered = evaluateRule(rule, rows, opts);
    expect(ordered.alerts.map((a) => a.eventIds.length)).toEqual([20000]);
    const threshold = validateRuleDocument({
      ...rule.document,
      match: {
        threshold: {
          group_by: ['identity'],
          distinct: [{ field: 'country', count: 2 }],
          window: '1m',
        },
      },
      tests: [],
    });
    if (!threshold.ok) throw new Error('Example rejected');
    const built = compileRule(threshold.document, { knownLists: new Set() });
    if (!built.ok) throw new Error('Example unavailable');
    const repeated = evaluateRule(built.rule, rows, opts);
    expect(repeated.alerts.map((a) => a.eventIds.length)).toEqual([20000]);
    const expired = rows.slice(0, 2).map((row, i) => ({ ...row, at: i * 60001 }));
    expect(evaluateRule(built.rule, expired, opts).alerts).toHaveLength(0);
    const boundary = rows.slice(0, 2).map((row, i) => ({ ...row, at: i * 60000 }));
    expect(evaluateRule(built.rule, boundary, opts).alerts[0]?.eventIds).toEqual(['1', '2']);
    const first = platformRules().find((r) => r.key === 'unfamiliar_region');
    if (!first) throw new Error('Missing history rule');
    const simultaneous = rows.slice(0, 2).map((row) => ({ ...row, at: 0, action: 'sign_in' }));
    expect(evaluateRule(first, simultaneous, opts).skippedNoHistory).toBe(2);
    expect(
      evaluateRule(
        first,
        [...simultaneous, { ...sample, id: '3', at: 1, action: 'sign_in', country: 'FR' }],
        opts
      ).alerts[0]?.eventIds
    ).toEqual(['3']);
    expect(
      evaluateRule(
        first,
        [
          ...simultaneous,
          { ...sample, id: '3', at: 91 * 86400000, action: 'sign_in', country: 'FR' },
        ],
        opts
      ).alerts
    ).toHaveLength(0);
  });
  it('uses standard documentation addresses only as local metadata', () => {
    expect(isAddress('192.0.2.5')).toBe(true);
    expect(isAddress('2001:db8::1%example')).toBe(false);
    expect(isAddressOrBlock('192.0.2.0/33')).toBe(false);
    expect(isAddressOrBlock('2001:db8::/129')).toBe(false);
    expect(networkOf('2001:db8::1')).toBe('2001:db8::/48');
    expect(addressInBlock('2001:db8::1', '2001:db8::/48')).toBe(true);
    expect(addressInBlock('192.0.2.7', '192.0.2.0/24')).toBe(true);
    expect(addressInBlock('192.0.2.7', '2001:db8::/48')).toBe(false);
  });
  it('evaluates a source-local sequence, maintains its cursor and avoids duplicate work', () =>
    withRuntimeTestDb(async (db) => {
      const now = new Date('2025-05-01T12:00:00Z');
      const context = { db, now: () => now, batchSize: 1 };
      await ensureDetectionRows(db);
      expect(await db`select id from detections where enabled`).toHaveLength(0);
      await db`update detections set enabled=true,enabled_at=${now}::timestamptz-interval '1 day' where key='role_then_export'`;
      await db`insert into events(source,actor_kind,actor_id,at,action,outcome,ingest_key) values
   ('sample','user','editor',${now}::timestamptz-interval '10 minutes','role_change','success','sample-1'),
   ('other','user','editor',${now}::timestamptz-interval '8 minutes','export','success','other-1')`;
      await evaluateNewEvents(context);
      expect(await db`select id from alerts`).toHaveLength(0);
      await db`insert into events(source,actor_kind,actor_id,at,action,outcome,ingest_key)
   values ('sample','user','editor',${now}::timestamptz - interval '1 second' + interval '250 microseconds','export','success','sample-2')`;
      await Promise.all([evaluateNewEvents(context), evaluateNewEvents(context)]);
      expect(await db`select event_count from alerts`).toEqual([{ event_count: 2 }]);
      expect(await db`select id from cases`).toHaveLength(1);
      expect(await db`select id from analysis_items`).toHaveLength(1);
      const replay = await rerunDetection({
        ...context,
        key: 'role_then_export',
        since: new Date(now.getTime() - 3600000),
        until: new Date(now.getTime() + 1),
      });
      expect(replay.alerts_opened).toBe(0);
      await db`update alerts set state='closed'`;
      await db`update cases set status='closed',closed_at=${now}`;
      const closed = await rerunDetection({
        ...context,
        key: 'role_then_export',
        since: new Date(now.getTime() - 3600000),
        until: now,
      });
      expect(closed.alerts_opened).toBe(0);
      expect(await db`select status from cases`).toEqual([{ status: 'closed' }]);
      expect(await db`select count(*)::int n from detection_versions`).toEqual([{ n: 39 }]);
      expect(await refreshBaselines(db, now)).toEqual({ events: 3, identities: 1 });
    }));

  it('bounds target subject keys and evaluates target-scoped rules without actor or network', () => {
    expect(targetSubjectKeyOf('share_family', 'budget')).toBe('share_family:budget');
    expect(targetSubjectKeyOf('cron_job', null)).toBe('cron_job');
    expect(targetSubjectKeyOf(null, null)).toBeNull();
    expect(targetSubjectKeyOf('  ', '  ')).toBeNull();
    const longId = 'a'.repeat(295) + '\uD83D\uDE00' + 'z'.repeat(20);
    const bounded = targetSubjectKeyOf('db_function', longId);
    expect(bounded).not.toBeNull();
    expect(bounded!.length).toBeLessThanOrEqual(300);
    expect(bounded!.isWellFormed()).toBe(true);

    const rule = platformRules().find((r) => r.key === 'webhook_failure_burst');
    if (!rule) throw new Error('Missing webhook_failure_burst rule');
    const makeRow = (id: number, targetId: string | null) =>
      asEvent({
        id: String(id),
        at: new Date(Date.UTC(2026, 11, 19, 12, 0, id * 10)),
        action: 'webhook_failed',
        source: 'monitor-staging',
        outcome: 'failure',
        actor_kind: 'system',
        actor_id: null,
        target_kind: targetId === null ? null : 'webhook_provider',
        target_id: targetId,
        ip: null,
        asn: null,
        country: null,
        user_agent: null,
        address_lists: [],
      });
    const rows = [
      ...Array.from({ length: 5 }, (_, i) => makeRow(i + 1, 'stripe')),
      ...Array.from({ length: 5 }, (_, i) => makeRow(i + 10, 'resend')),
      ...Array.from({ length: 5 }, (_, i) => makeRow(i + 20, null)),
    ];
    const { alerts } = evaluateRule(rule, rows, {
      accepted: new Set(rows.map((r) => r.id)),
      lists: () => false,
      admins: new Set(),
    });
    expect(alerts.map((a) => [a.identity, a.network, a.subjectKey, a.eventIds.length])).toEqual([
      [null, null, 'webhook_provider:stripe', 5],
      [null, null, 'webhook_provider:resend', 5],
    ]);
  });

  it('persists, deduplicates and exposes target subject_key across alerts and cases', () =>
    withRuntimeTestDb(async (db) => {
      const now = new Date('2026-12-19T12:00:00Z');
      await ensureDetectionRows(db);
      await db`
        update detections set enabled = true, enabled_at = ${now}::timestamptz - interval '1 day'
        where key in ('webhook_failure_burst', 'cron_job_modified')`;
      // First 5 Stripe failures open 1 alert + 1 case with subject_key = webhook_provider:stripe.
      for (let i = 1; i <= 5; i += 1) {
        await db`
          insert into events (source, actor_kind, actor_id, target_kind, target_id, at, action, outcome, ingest_key)
          values ('monitor-staging', 'system', null, 'webhook_provider', 'stripe',
                  ${new Date(now.getTime() - (10 - i) * 30_000)}, 'webhook_failed', 'failure', ${'stripe-' + String(i)})`;
      }
      // 1 Resend failure is below threshold; 1 cron job change opens a separate case/alert.
      await db`
        insert into events (source, actor_kind, actor_id, target_kind, target_id, at, action, outcome, ingest_key)
        values ('monitor-staging', 'system', null, 'cron_job', 'nightly_cleanup',
                ${new Date(now.getTime() - 60_000)}, 'cron_job_changed', 'success', 'cron-1')`;

      const first = await evaluateNewEvents({ db, now: () => now });
      expect(first.alerts_opened).toBe(2);
      expect(first.cases_opened).toBe(2);

      // Two more Stripe failures merge into the existing open Stripe alert and case (no duplicate alert/case).
      for (let i = 6; i <= 7; i += 1) {
        await db`
          insert into events (source, actor_kind, actor_id, target_kind, target_id, at, action, outcome, ingest_key)
          values ('monitor-staging', 'system', null, 'webhook_provider', 'stripe',
                  ${new Date(now.getTime() - (10 - i) * 10_000)}, 'webhook_replayed', 'failure', ${'stripe-' + String(i)})`;
      }
      // A different cron job opens its own alert + case rather than colliding with nightly_cleanup.
      await db`
        insert into events (source, actor_kind, actor_id, target_kind, target_id, at, action, outcome, ingest_key)
        values ('monitor-staging', 'system', null, 'cron_job', 'billing_sync',
                ${new Date(now.getTime() - 5_000)}, 'cron_job_changed', 'success', 'cron-2')`;

      const second = await evaluateNewEvents({ db, now: () => now });
      expect(second.alerts_updated).toBe(1);
      expect(second.alerts_opened).toBe(1);
      expect(second.cases_opened).toBe(1);

      const listed = (await invokeWith([alertsSearch], ctxFor(db, SYSTEM, now), 'alerts.search', {
        limit: 10,
      })) as {
        items: {
          detection: string;
          actor_kind: string | null;
          actor_id: unknown;
          network: string | null;
          subject_key: { untrusted: true; text: string } | null;
          event_count: number;
          case_id: string | null;
        }[];
      };
      const bySubject = new Map(listed.items.map((item) => [item.subject_key?.text, item]));
      expect(bySubject.get('webhook_provider:stripe')).toMatchObject({
        detection: 'webhook_failure_burst',
        actor_kind: null,
        actor_id: null,
        network: null,
        subject_key: { untrusted: true, text: 'webhook_provider:stripe' },
        event_count: 7,
      });
      expect(bySubject.get('cron_job:nightly_cleanup')).toMatchObject({
        detection: 'cron_job_modified',
        subject_key: { untrusted: true, text: 'cron_job:nightly_cleanup' },
        event_count: 1,
      });
      expect(bySubject.get('cron_job:billing_sync')).toMatchObject({
        detection: 'cron_job_modified',
        subject_key: { untrusted: true, text: 'cron_job:billing_sync' },
        event_count: 1,
      });
      const stripeCaseId = bySubject.get('webhook_provider:stripe')?.case_id;
      const cronCaseId = bySubject.get('cron_job:nightly_cleanup')?.case_id;
      expect(stripeCaseId).toBeTruthy();
      expect(cronCaseId).toBeTruthy();
      expect(stripeCaseId).not.toBe(cronCaseId);

      const detail = await db.begin((tx) => readCase(tx, stripeCaseId!, false, now));
      expect(detail.alerts[0]?.subject_key).toEqual({
        untrusted: true,
        text: 'webhook_provider:stripe',
      });
    }));

  it('requires both target_kind and target_id for target thresholds and preserves distinct target matches in hunts', () =>
    withRuntimeTestDb(async (db) => {
      const base = platformRules().find((r) => r.key === 'webhook_failure_burst')!.document;
      // Only target_id or only target_kind in group_by must be rejected for target-subject thresholds.
      expect(
        validateRuleDocument({
          ...base,
          match: { threshold: { window: '10m', group_by: ['target_id'], count: 5 } },
        }).ok
      ).toBe(false);
      expect(
        validateRuleDocument({
          ...base,
          match: { threshold: { window: '10m', group_by: ['target_kind'], count: 5 } },
        }).ok
      ).toBe(false);
      expect(
        validateRuleDocument({
          ...base,
          match: { threshold: { window: '10m', group_by: ['target_kind', 'target_id'], count: 5 } },
        }).ok
      ).toBe(true);

      // Events sharing the same target_id across different target_kinds never pool into one threshold window.
      const rule = platformRules().find((r) => r.key === 'webhook_failure_burst')!;
      const mixedRows = [
        ...Array.from({ length: 3 }, (_, i) =>
          asEvent({
            id: String(i + 1),
            at: new Date(Date.UTC(2026, 11, 19, 12, 0, i * 10)),
            action: 'webhook_failed',
            source: 'monitor-staging',
            outcome: 'failure',
            actor_kind: 'system',
            actor_id: null,
            target_kind: 'webhook_provider',
            target_id: 'shared-id',
            ip: null,
            asn: null,
            country: null,
            user_agent: null,
            address_lists: [],
          })
        ),
        ...Array.from({ length: 3 }, (_, i) =>
          asEvent({
            id: String(i + 10),
            at: new Date(Date.UTC(2026, 11, 19, 12, 0, (i + 3) * 10)),
            action: 'webhook_failed',
            source: 'monitor-staging',
            outcome: 'failure',
            actor_kind: 'system',
            actor_id: null,
            target_kind: 'share_family',
            target_id: 'shared-id',
            ip: null,
            asn: null,
            country: null,
            user_agent: null,
            address_lists: [],
          })
        ),
      ];
      expect(
        evaluateRule(rule, mixedRows, {
          accepted: new Set(mixedRows.map((r) => r.id)),
          lists: () => false,
          admins: new Set(),
        }).alerts
      ).toHaveLength(0);

      // Historical hunt on target-scoped detection keeps each target subject separate and records subject_key.
      const since = new Date('2026-12-19T11:00:00Z');
      const until = new Date('2026-12-19T13:00:00Z');
      for (const provider of ['stripe', 'resend']) {
        for (let i = 1; i <= 5; i += 1) {
          await db`
            insert into events (source, actor_kind, actor_id, target_kind, target_id, at, action, outcome, ingest_key)
            values ('monitor-staging', 'system', null, 'webhook_provider', ${provider},
                    ${new Date(since.getTime() + i * 30_000)}, 'webhook_failed', 'failure',
                    ${provider + '-' + String(i)})`;
        }
      }
      const huntId = randomUUID();
      await db`
        insert into hunts (id, started_by_kind, since, until, document)
        values (${huntId}, 'system', ${since}, ${until}, ${db.json(base)})`;
      const outcome = await runHunt({ db, huntId, now: until });
      expect(outcome.matches).toBe(2);
      const stored = await db<{ evidence: Record<string, unknown>; event_count: number }[]>`
        select evidence, event_count from hunt_matches where hunt_id = ${huntId} order by evidence->>'subject_key'`;
      expect(stored).toEqual([
        {
          event_count: 5,
          evidence: { count: 5, minutes: 2, subject_key: 'webhook_provider:resend' },
        },
        {
          event_count: 5,
          evidence: { count: 5, minutes: 2, subject_key: 'webhook_provider:stripe' },
        },
      ]);
    }));

  it('hashes long user_agent subject keys without collision and evaluates distributed credential stuffing in Postgres', () =>
    withRuntimeTestDb(async (db) => {
      const longA = 'SyntheticClient/1.0 ' + 'x'.repeat(280) + '-alpha';
      const longB = 'SyntheticClient/1.0 ' + 'x'.repeat(280) + '-beta';
      const keyA = userAgentSubjectKeyOf(longA);
      const keyB = userAgentSubjectKeyOf(longB);
      expect(keyA).not.toBeNull();
      expect(keyB).not.toBeNull();
      expect(keyA!.startsWith('ua#=')).toBe(true);
      expect(keyA!.length).toBeLessThanOrEqual(300);
      expect(keyB!.length).toBeLessThanOrEqual(300);
      expect(keyA).not.toBe(keyB);
      // Distinct prefixes prevent raw values from colliding with hashed tails or target keys.
      expect(userAgentSubjectKeyOf(keyA!.slice(4))).not.toBe(keyA);
      expect(userAgentSubjectKeyOf('SyntheticBrowser/10.0')).toBe('ua=SyntheticBrowser/10.0');
      expect(userAgentSubjectKeyOf('SyntheticBrowser/10.0')).not.toBe(
        targetSubjectKeyOf('user_agent', 'SyntheticBrowser/10.0')
      );
      expect(userAgentSubjectKeyOf('   ')).toBeNull();

      await ensureDetectionRows(db);
      const now = new Date('2026-12-20T12:00:00.000Z');
      await db`
        update detections set enabled = true, enabled_at = ${new Date(now.getTime() - 7200_000)}
        where key = 'distributed_credential_stuffing'`;
      for (let i = 0; i < 60; i += 1) {
        const ip = `198.51.100.${(i % 20) + 1}`;
        // Alternate padded and unpadded user_agent values to confirm they pool into one subject.
        const ua = i % 2 === 0 ? 'SyntheticBrowser/10.0' : '  SyntheticBrowser/10.0  ';
        await db`
          insert into events (
            source, ingest_key, at, actor_kind, action, outcome, ip, user_agent
          )
          values (
            'provider-auth0-0123456789abcdef', ${'ua-ev-' + i}, ${new Date(now.getTime() - (60 - i) * 1000)},
            'anonymous', 'sign_in_failed', 'failure', ${ip}::inet, ${ua}
          )`;
      }
      const res = await evaluateNewEvents({ db, now: () => now });
      expect(res.alerts_opened).toBe(1);
      const [alert] = await db<{ subject_key: string | null }[]>`select subject_key from alerts`;
      expect(alert?.subject_key).toBe('ua=SyntheticBrowser/10.0');
    }));

  it.each([
    ['a tab', '\t'],
    ['a no-break space', '\u00a0'],
  ])('alerts on a flood whose user agent ends in %s', (_name, pad) =>
    withRuntimeTestDb(async (db) => {
      await ensureDetectionRows(db);
      const now = new Date('2026-12-20T12:00:00.000Z');
      await db`
        update detections set enabled = true, enabled_at = ${new Date(now.getTime() - 7200_000)}
        where key = 'distributed_credential_stuffing'`;
      await db`
        insert into events (source, ingest_key, at, actor_kind, action, outcome, ip, user_agent)
        select 'northwind-prod', 'pad-' || g, ${now}::timestamptz - g * interval '1 second',
          'anonymous', 'sign_in_failed', 'failure', ('198.51.100.' || (1 + g % 20))::inet,
          ${'SyntheticBrowser/10.0' + pad}
        from generate_series(1, 60) as g`;
      expect((await evaluateNewEvents({ db, now: () => now })).alerts_opened).toBe(1);
      expect(await db`select subject_key, event_count from alerts`).toEqual([
        { subject_key: 'ua=SyntheticBrowser/10.0', event_count: 60 },
      ]);
    })
  );

  it('trims in SQL exactly the characters that trim() removes', () => {
    const trimmed = Array.from({ length: 0x10000 }, (_, code) => String.fromCharCode(code)).filter(
      (char) => char.trim() === ''
    );
    expect([...TRIMMED_CHARACTERS].sort()).toEqual(trimmed.sort());
  });

  it('keeps the user agent rules under the context limit through a flood of 50 records a second', () =>
    withRuntimeTestDb(async (db) => {
      await ensureDetectionRows(db);
      const now = new Date('2026-12-20T12:00:00.000Z');
      // 20 minutes of each action. Only the last page of each is unread, so all of it is context.
      for (const [key, action] of [
        ['distributed_credential_stuffing', 'sign_in_failed'],
        ['signup_bot_burst', 'account_created'],
      ] as const) {
        await db`
          insert into events (source, ingest_key, at, actor_kind, action, outcome, ip, user_agent)
          select 'northwind-prod', ${action} || g,
            ${now}::timestamptz - (60000 - g) * interval '20 milliseconds',
            'anonymous', ${action}, 'failure', ('198.51.100.' || (1 + g % 20))::inet,
            'SyntheticBrowser/10.0'
          from generate_series(1, 60000) as g`;
        await db`
          update detections set enabled = true, enabled_at = ${new Date(now.getTime() - 7200_000)},
            cursor_event_id = (select max(id) - 500 from events)
          where key = ${key}`;
      }
      // Rules run in key order, so the second alert also shows that the first rule did not stop the run.
      const result = await evaluateNewEvents({ db, now: () => now });
      expect(result).toMatchObject({ detections: 2, alerts_opened: 2 });
      expect(
        await db`select d.key from alerts a join detections d on d.id = a.detection_id order by d.key`
      ).toEqual([{ key: 'distributed_credential_stuffing' }, { key: 'signup_bot_burst' }]);
    }));

  it('keeps running later rules when one rule exceeds the context limit', () =>
    withRuntimeTestDb(async (db) => {
      await ensureDetectionRows(db);
      const now = new Date('2026-12-20T12:00:00.000Z');
      const context = { db, now: () => now };
      const message = 'Too many context records. Select a shorter time range.';
      // One monitoring account signs in every two minutes for 80 days, so even one of its new
      // events needs more than 50,000 earlier ones. Newest first, so any page of it overflows.
      await db`
        insert into events (source, ingest_key, at, actor_kind, actor_id, action, outcome, country)
        select 'northwind-prod', 'check-' || g, ${now}::timestamptz - g * interval '2 minutes',
          'user', 'login-monitor', 'sign_in', 'success', 'CA'
        from generate_series(1, 57600) as g`;
      await db`
        insert into events (source, ingest_key, at, actor_kind, actor_id, target_kind, target_id, action, outcome)
        select 'northwind-prod', 'delete-' || g, ${now}::timestamptz - g * interval '10 seconds',
          'user', 'editor', 'record', 'record-' || g, 'delete', 'success'
        from generate_series(1, 8) as g
        union all
        select 'northwind-prod', 'webhook-' || g, ${now}::timestamptz - g * interval '10 seconds',
          'system', null, 'webhook_provider', 'payments', 'webhook_failed', 'failure'
        from generate_series(1, 8) as g`;
      await db`
        update detections set enabled = true, enabled_at = ${new Date(now.getTime() - 3600_000)}
        where key in ('rapid_deletions', 'unfamiliar_region', 'webhook_failure_burst')`;
      const [high] = await db<{ id: string }[]>`select max(id)::text as id from events`;
      const state = () => db`
        select key, cursor_event_id::text as cursor, last_run_at is not null as ran
        from detections where enabled order by key`;

      // Stopping the job still stops the run at once, before the risk scores and later rules.
      const stop = new AbortController();
      await expect(
        evaluateNewEvents({
          ...context,
          signal: stop.signal,
          alertOpened: () => {
            stop.abort(new Error('Stopped.'));
          },
        })
      ).rejects.toThrow('Stopped.');
      expect(await state()).toEqual([
        { key: 'rapid_deletions', cursor: high?.id, ran: true },
        { key: 'unfamiliar_region', cursor: '0', ran: false },
        { key: 'webhook_failure_burst', cursor: '0', ran: false },
      ]);
      expect(await db`select identity_key from identity_risk`).toHaveLength(0);

      for (let attempt = 0; attempt < 2; attempt += 1) {
        const error: unknown = await evaluateNewEvents(context).catch((e: unknown) => e);
        expect(await state()).toEqual([
          { key: 'rapid_deletions', cursor: high?.id, ran: true },
          { key: 'unfamiliar_region', cursor: '0', ran: false },
          { key: 'webhook_failure_burst', cursor: high?.id, ran: true },
        ]);
        expect(error).toMatchObject({
          name: 'ContextLimitError',
          message: 'Too many context records for these rules: unfamiliar_region.',
        });
        expect(
          await db`
            select d.key, a.event_count from alerts a join detections d on d.id = a.detection_id
            order by d.key`
        ).toEqual([
          { key: 'rapid_deletions', event_count: 8 },
          { key: 'webhook_failure_burst', event_count: 8 },
        ]);
        expect(await db`select identity_key from identity_risk`).toEqual([
          { identity_key: 'user:editor' },
        ]);
      }

      // A check of stored activity has a range to shorten, so it keeps its own message.
      await expect(
        rerunDetection({
          ...context,
          key: 'unfamiliar_region',
          since: new Date(now.getTime() - 85 * 86_400_000),
          until: now,
        })
      ).rejects.toThrow(message);
    }));

  it('evaluates fewer new events at a time when a full page exceeds the context limit', () =>
    withRuntimeTestDb(async (db) => {
      await ensureDetectionRows(db);
      const now = new Date('2026-12-20T12:00:00.000Z');
      const fresh = new Date(now.getTime() - 3600_000);
      // 520 people with 110 earlier sign-ins each. A page of 500 needs 55,500 records.
      await db`
        insert into events (source, ingest_key, at, actor_kind, actor_id, action, outcome, country)
        select 'northwind-prod', 'past-' || p || '-' || g,
          ${now}::timestamptz - interval '1 day' - g * interval '18 hours',
          'user', 'person-' || p, 'sign_in', 'success', 'CA'
        from generate_series(1, 520) as p, generate_series(1, 110) as g`;
      // The first full page fits. The second one does not, and holds the only new region.
      await db`
        insert into events (source, ingest_key, at, actor_kind, actor_id, action, outcome, country)
        select 'northwind-prod', 'quiet-' || g, ${now}::timestamptz - interval '30 minutes',
          'user', 'quiet', 'sign_in', 'success', 'CA'
        from generate_series(1, 500) as g`;
      await db`
        insert into events (source, ingest_key, at, actor_kind, actor_id, action, outcome, country)
        select 'northwind-prod', 'new-' || p, ${now}::timestamptz - interval '10 minutes',
          'user', 'person-' || p, 'sign_in', 'success', case when p = 300 then 'DE' else 'CA' end
        from generate_series(1, 520) as p`;
      await db`
        update detections set enabled = true, enabled_at = ${fresh}
        where key = 'unfamiliar_region'`;

      const result = await evaluateNewEvents({ db, now: () => now });
      expect(result).toMatchObject({ detections: 1, events_judged: 1020, alerts_opened: 1 });
      expect(await db`select actor_id, event_count from alerts`).toEqual([
        { actor_id: 'person-300', event_count: 1 },
      ]);
      expect(
        await db`
          select cursor_event_id = (select max(id) from events) as done
          from detections where key = 'unfamiliar_region'`
      ).toEqual([{ done: true }]);
    }));

  it('stops retrying an oversized rule after a while and continues in the next run', () =>
    withRuntimeTestDb(async (db) => {
      await ensureDetectionRows(db);
      const start = new Date('2026-12-20T12:00:00.000Z');
      // Two login checks sign in every four minutes for 72 days. One of them fits in a page, both
      // together do not, and their events alternate. So only pages of one new event fit.
      await db`
        insert into events (source, ingest_key, at, actor_kind, actor_id, action, outcome, country)
        select 'northwind-prod', 'check-' || a || '-' || g,
          ${start}::timestamptz - g * interval '4 minutes', 'user', 'login-check-' || a,
          'sign_in', 'success', case when g = 6 and a = 2 then 'DE' else 'CA' end
        from generate_series(26000, 1, -1) as g, generate_series(1, 2) as a
        order by g desc, a`;
      await db`
        insert into events (source, ingest_key, at, actor_kind, actor_id, target_kind, target_id, action, outcome)
        select 'northwind-prod', 'delete-' || g, ${start}::timestamptz - g * interval '10 seconds',
          'user', 'editor', 'record', 'record-' || g, 'delete', 'success'
        from generate_series(1, 8) as g`;
      // A second rule with the same problem. It runs after the first one.
      const rule = platformRules().find((r) => r.key === 'unfamiliar_region');
      if (!rule) throw new Error('Missing region rule');
      await db`
        with d as (
          insert into detections (key, title, severity, definition, kind, version, created_by)
          values ('zz_region_copy', 'Region copy', 'low', '{}', 'rule', 1, 'system') returning id
        )
        insert into detection_versions (detection_id, version, document, created_by_kind)
        select id, 1, ${db.json({ ...rule.document, key: 'zz_region_copy' })}, 'system' from d`;
      await db`
        update detections set enabled = true, enabled_at = ${new Date(start.getTime() - 25 * 60_000)}
        where key in ('rapid_deletions', 'unfamiliar_region', 'zz_region_copy')`;
      const unread = () => db<{ key: string; events: number }[]>`
        select d.key, (select count(*)::int from events e where e.id > d.cursor_event_id
          and e.action = 'sign_in' and e.at > d.enabled_at) as events
        from detections d where d.enabled and d.key <> 'rapid_deletions' order by d.key`;
      const scored = () => db`select identity_key from identity_risk order by identity_key`;
      expect(await unread()).toEqual([
        { key: 'unfamiliar_region', events: 12 },
        { key: 'zz_region_copy', events: 12 },
      ]);

      // A clock that moves three seconds each time it is read.
      let reads = 0;
      const now = () => new Date(start.getTime() + reads++ * 3000);

      // The risk scores do not wait for the retries, which the job limit can cut short.
      const stop = new AbortController();
      await expect(
        evaluateNewEvents({
          db,
          now,
          signal: stop.signal,
          heartbeat: () => {
            stop.abort(new Error('Stopped.'));
            return Promise.resolve();
          },
        })
      ).rejects.toThrow('Stopped.');
      expect(await unread()).toEqual([
        { key: 'unfamiliar_region', events: 11 },
        { key: 'zz_region_copy', events: 12 },
      ]);
      expect(await scored()).toEqual([{ identity_key: 'user:editor' }]);

      // Each rule gets its own share of time, so the first one does not hold up the second.
      const result = await evaluateNewEvents({ db, now });
      expect(result).toMatchObject({ detections: 2, alerts_opened: 2 });
      const left = await unread();
      expect(left).toHaveLength(2);
      for (const { key, events } of left) {
        expect(events, key).toBeGreaterThan(0);
        expect(events, key).toBeLessThan(11);
      }
      // The retries opened alerts, so the scores include them.
      expect(await scored()).toEqual([
        { identity_key: 'user:editor' },
        { identity_key: 'user:login-check-2' },
      ]);
    }));

  it('describes refused signups as attempts, not accounts', () => {
    const rule = platformRules().find((r) => r.key === 'signup_bot_burst');
    if (!rule) throw new Error('Missing signup rule');
    const start = Date.parse('2026-12-20T12:00:00.000Z');
    const events = Array.from({ length: 20 }, (_, i) =>
      asEvent({
        id: String(i + 1),
        at: new Date(start + i * 1000),
        action: 'account_created',
        outcome: 'failure',
        source: 'northwind-prod',
        actor_kind: 'anonymous',
        actor_id: null,
        target_kind: null,
        target_id: null,
        ip: '198.51.100.40',
        country: null,
        asn: null,
        user_agent: 'SyntheticSignupBot/1.0',
        address_lists: [],
      })
    );
    const { alerts } = evaluateRule(rule, events, {
      accepted: new Set(events.map((event) => event.id)),
      lists: () => false,
      admins: new Set(),
    });
    expect(alerts.map((alert) => alert.summary)).toEqual([
      'Automated account signup burst (20 attempts)',
    ]);
  });

  it('scales sub-hour anomaly baselines to the actual window duration rather than flooring at 1h', () => {
    const checked = validateRuleDocument({
      key: 'short_window_velocity_anomaly',
      title: 'Short window velocity anomaly',
      description: 'Verifies 15-minute baseline scaling.',
      severity: 'high',
      events: { actions: ['export'], where: [{ field: 'outcome', equals: 'success' }] },
      match: {
        anomaly: {
          window: '15m',
          by: 'identity',
          baseline_multiplier: 3,
          needs_history: true,
        },
      },
      alert: { subject: ['identity'], title: 'Burst ({count} records)' },
    });
    if (!checked.ok) throw new Error('Rule invalid');
    const compiled = compileRule(checked.document, { knownLists: new Set() });
    if (!compiled.ok) throw new Error('Rule failed compile');

    const baselines = new Map([
      [
        'user:northwind-analyst',
        {
          active_days: 10,
          events: 960,
          enough_history: true,
          countries: ['US'],
          network_numbers: [64512],
          networks: 1,
          usual_hours_utc: [12],
          busiest_day: { export: 120 },
          // Daily median 96 => 1 expected event per 15-minute window (96 * 15 / 1440 = 1), NOT 4!
          action_daily_median: { export: 96 },
          action_daily_mad: { export: 9.6 },
        },
      ],
    ]);

    const makeExport = (id: number, offsetSec: number) =>
      asEvent({
        id: String(id),
        at: new Date(Date.UTC(2026, 4, 15, 12, 0, offsetSec)),
        action: 'export',
        source: 'northwind-app',
        outcome: 'success',
        actor_kind: 'user',
        actor_id: 'northwind-analyst',
        target_kind: 'record',
        target_id: 'ledger',
        ip: null,
        asn: null,
        country: null,
        user_agent: null,
        address_lists: [],
      });

    // 2 events in 15m => 2 / 1 = 2x < 3x -> no fire
    const twoRows = [makeExport(1, 0), makeExport(2, 60)];
    expect(
      evaluateRule(compiled.rule, twoRows, {
        accepted: new Set(twoRows.map((r) => r.id)),
        lists: () => false,
        admins: new Set(),
        baselines,
      }).alerts
    ).toHaveLength(0);

    // 3 events in 15m => 3 / 1 = 3x >= 3x -> fires! (Would have missed if floored at 1h expecting 4.)
    const threeRows = [makeExport(1, 0), makeExport(2, 60), makeExport(3, 120)];
    const hit = evaluateRule(compiled.rule, threeRows, {
      accepted: new Set(threeRows.map((r) => r.id)),
      lists: () => false,
      admins: new Set(),
      baselines,
    });
    expect(hit.alerts).toHaveLength(1);
    expect(hit.alerts[0]?.eventIds).toEqual(['1', '2', '3']);
  });

  it('maintains incremental spray_entropy counts across 20,000 rows, window expiration, and null values', () => {
    const rule = platformRules().find((r) => r.key === 'ai_agent_mcp_runaway_enumeration');
    if (!rule) throw new Error('Missing ai_agent_mcp_runaway_enumeration rule');
    const baseMs = Date.UTC(2026, 4, 15, 12, 0, 0);
    const rows = Array.from({ length: 20_000 }, (_, i) =>
      asEvent({
        id: String(i + 1),
        at: new Date(baseMs + i * 25), // 500s total (< 10m window)
        action: 'key_used',
        source: 'northwind-mcp',
        outcome: 'success',
        actor_kind: 'api_key',
        actor_id: 'mcp-agent-key-01',
        target_kind: 'mcp_server',
        target_id: `mcp-resource-${i + 1}`,
        ip: null,
        asn: null,
        country: null,
        user_agent: null,
        address_lists: [],
      })
    );
    const started = performance.now();
    const res = evaluateRule(rule, rows, {
      accepted: new Set(rows.map((r) => r.id)),
      lists: () => false,
      admins: new Set(),
    });
    const elapsedMs = performance.now() - started;
    expect(res.alerts).toHaveLength(1);
    expect(res.alerts[0]?.eventIds).toHaveLength(20_000);
    expect(elapsedMs).toBeLessThan(3000);

    // Sliding expiration & null handling on country spray_entropy
    const geoSprayDoc = validateRuleDocument({
      key: 'geo_spray_test',
      title: 'Geo spray test',
      description: 'Verifies sliding expiration and null skipping for spray_entropy.',
      severity: 'high',
      events: { actions: ['read'] },
      match: {
        anomaly: {
          window: '10m',
          by: 'identity',
          min_events: 4,
          spray_entropy: { field: 'country', min_distinct: 4, min_entropy: 0.75 },
          needs_history: false,
        },
      },
      alert: { subject: ['identity'], title: 'Geo spray ({count} records)' },
    });
    if (!geoSprayDoc.ok) throw new Error('Geo spray invalid');
    const geoBuilt = compileRule(geoSprayDoc.document, { knownLists: new Set() });
    if (!geoBuilt.ok) throw new Error('Geo spray compile failed');

    const geoRows = [
      // 3 distinct countries + 2 nulls in first minute, then 11 minutes later (expired!) 3 distinct countries
      ...(['US', 'DE', 'JP', null, null] as const).map((country, i) =>
        asEvent({
          id: String(i + 1),
          at: new Date(baseMs + i * 10_000),
          action: 'read',
          source: 'northwind-app',
          outcome: 'success',
          actor_kind: 'user',
          actor_id: 'alice',
          target_kind: null,
          target_id: null,
          ip: null,
          asn: null,
          country,
          user_agent: null,
          address_lists: [],
        })
      ),
      ...(['GB', 'FR', 'CA'] as const).map((country, i) =>
        asEvent({
          id: String(i + 10),
          at: new Date(baseMs + 11 * 60_000 + i * 10_000),
          action: 'read',
          source: 'northwind-app',
          outcome: 'success',
          actor_kind: 'user',
          actor_id: 'alice',
          target_kind: null,
          target_id: null,
          ip: null,
          asn: null,
          country,
          user_agent: null,
          address_lists: [],
        })
      ),
    ];
    expect(
      evaluateRule(geoBuilt.rule, geoRows, {
        accepted: new Set(geoRows.map((r) => r.id)),
        lists: () => false,
        admins: new Set(),
      }).alerts
    ).toHaveLength(0);
  });

  it('reports readsAddressData for anomaly spray_entropy address-derived fields', () => {
    const makeSprayDoc = (
      field:
        'country' | 'asn' | 'network' | 'target_id' | 'identity' | 'target_identity' | 'user_agent'
    ) => {
      const parsed = validateRuleDocument({
        key: `spray_${field}`,
        title: `Spray on ${field}`,
        description: 'Checks readsAddressData detection for spray_entropy fields.',
        severity: 'medium',
        events: { actions: ['read'] },
        match: {
          anomaly: {
            window: '10m',
            by: 'identity',
            spray_entropy: { field, min_distinct: 5, min_entropy: 0.7 },
            needs_history: false,
          },
        },
        alert: { subject: ['identity'], title: 'Spray ({count} records)' },
      });
      if (!parsed.ok) throw new Error(`Invalid spray rule for ${field}`);
      return parsed.document;
    };

    expect(readsAddressData(makeSprayDoc('country'))).toBe(true);
    expect(readsAddressData(makeSprayDoc('asn'))).toBe(true);
    expect(readsAddressData(makeSprayDoc('network'))).toBe(true);
    expect(readsAddressData(makeSprayDoc('target_id'))).toBe(false);
    expect(readsAddressData(makeSprayDoc('identity'))).toBe(false);
    expect(readsAddressData(makeSprayDoc('target_identity'))).toBe(false);
    expect(readsAddressData(makeSprayDoc('user_agent'))).toBe(false);
  });

  it('preserves separate baseline history across small live pages for network and target anomalies', () =>
    withRuntimeTestDb(async (db) => {
      const now = new Date('2026-05-15T14:30:00Z');
      const netDoc = validateRuleDocument({
        key: 'network_velocity_anomaly_pg',
        title: 'Network velocity anomaly',
        description: 'Fires when a network surges 4x above its prior baseline.',
        severity: 'high',
        events: { actions: ['read'], where: [{ field: 'outcome', equals: 'success' }] },
        match: {
          anomaly: {
            window: '1h',
            by: 'network',
            min_events: 4,
            baseline_multiplier: 4,
            needs_history: true,
          },
        },
        alert: { subject: ['network'], title: 'Network surge ({count} records)' },
      });
      const tgtDoc = validateRuleDocument({
        key: 'target_velocity_anomaly_pg',
        title: 'Target velocity anomaly',
        description: 'Fires when a target surges 4x above its prior baseline.',
        severity: 'high',
        events: { actions: ['read'], where: [{ field: 'outcome', equals: 'success' }] },
        match: {
          anomaly: {
            window: '1h',
            by: 'target',
            min_events: 4,
            baseline_multiplier: 4,
            needs_history: true,
          },
        },
        alert: { subject: ['target'], title: 'Target surge ({count} records)' },
      });
      if (!netDoc.ok || !tgtDoc.ok) throw new Error('Anomaly rules invalid');
      const netRule = compileRule(netDoc.document, { knownLists: new Set() });
      const tgtRule = compileRule(tgtDoc.document, { knownLists: new Set() });
      if (!netRule.ok || !tgtRule.ok) throw new Error('Anomaly rules compile failed');

      // Seed 3 prior days of quiet baseline (1 event per day) for network 198.51.100.0/24 and target storage_bucket:ledger-a.
      for (const dayOffset of [3, 2, 1]) {
        const at = new Date(now.getTime() - dayOffset * 86_400_000);
        await db`
          insert into events (source, actor_kind, actor_id, target_kind, target_id, ip, at, action, outcome, ingest_key)
          values (
            'northwind-prod', 'user', 'alice', 'storage_bucket', 'ledger-a', '198.51.100.14',
            ${at}, 'read', 'success', ${'hist-' + String(dayOffset)}
          )`;
      }
      // Also seed 1 quiet normal event on day 4 for another network/target WITH history (should NOT fire).
      for (const dayOffset of [3, 2, 1]) {
        const at = new Date(now.getTime() - dayOffset * 86_400_000);
        await db`
          insert into events (source, actor_kind, actor_id, target_kind, target_id, ip, at, action, outcome, ingest_key)
          values (
            'northwind-prod', 'user', 'bob', 'storage_bucket', 'ledger-quiet', '203.0.113.10',
            ${at}, 'read', 'success', ${'quiet-hist-' + String(dayOffset)}
          )`;
      }
      const enabledAt = new Date(now.getTime() - 2 * 3_600_000);
      // Day 4 quiet event (only 1 event in matching window -> baseline history must NOT inflate matching window count).
      await db`
        insert into events (source, actor_kind, actor_id, target_kind, target_id, ip, at, action, outcome, ingest_key)
        values (
          'northwind-prod', 'user', 'bob', 'storage_bucket', 'ledger-quiet', '203.0.113.10',
          ${new Date(now.getTime() - 20 * 60_000)}, 'read', 'success', 'quiet-live-1'
        )`;
      // Day 4 burst of 4 events for network 198.51.100.0/24 and target storage_bucket:ledger-a (4x median 1 -> fire!).
      for (let i = 1; i <= 4; i += 1) {
        await db`
          insert into events (source, actor_kind, actor_id, target_kind, target_id, ip, at, action, outcome, ingest_key)
          values (
            'northwind-prod', 'user', 'alice', 'storage_bucket', 'ledger-a', '198.51.100.14',
            ${new Date(now.getTime() - (10 - i) * 60_000)}, 'read', 'success', ${'live-' + String(i)}
          )`;
      }
      // Day 4 burst of 4 events for brand-new network/target with NO prior history -> must skip (no fire).
      for (let i = 1; i <= 4; i += 1) {
        await db`
          insert into events (source, actor_kind, actor_id, target_kind, target_id, ip, at, action, outcome, ingest_key)
          values (
            'northwind-prod', 'user', 'carol', 'storage_bucket', 'ledger-brand-new', '192.0.2.50',
            ${new Date(now.getTime() - (10 - i) * 60_000)}, 'read', 'success', ${'new-' + String(i)}
          )`;
      }

      const [maxRow] = await db<{ maxId: string }[]>`select max(id)::text as "maxId" from events`;
      const maxId = maxRow!.maxId;

      // Page 1 event at a time (limit: 1) so each page sees only a tiny live slice!
      const runPaged = async (rule: typeof netRule.rule) => {
        let after = '0';
        const firedSubjects: string[] = [];
        let skipped = 0;
        for (;;) {
          const page = await db.begin((tx) =>
            evaluatePage(tx, rule, { after, through: maxId, limit: 1, now, enabledAt })
          );
          for (const a of page.alerts) {
            firedSubjects.push(a.network ?? a.subjectKey ?? '');
          }
          skipped += page.skippedNoHistory;
          after = page.cursor;
          if (page.done) break;
        }
        return { firedSubjects, skipped };
      };

      const netRes = await runPaged(netRule.rule);
      expect(netRes.firedSubjects).toEqual(['198.51.100.0/24']);
      expect(netRes.skipped).toBeGreaterThanOrEqual(1);

      const tgtRes = await runPaged(tgtRule.rule);
      expect(tgtRes.firedSubjects).toEqual(['storage_bucket:ledger-a']);
      expect(tgtRes.skipped).toBeGreaterThanOrEqual(1);
    }));

  it.each([
    ['spaces', '  '],
    ['a tab', '\t'],
    ['a no-break space', '\u00a0'],
  ])('compares a user_agent anomaly with its own history when that is padded with %s', (_n, pad) =>
    withRuntimeTestDb(async (db) => {
      const now = new Date('2026-05-15T14:30:00Z');
      const checked = validateRuleDocument({
        key: 'user_agent_velocity_anomaly_pg',
        title: 'User agent velocity anomaly',
        description: 'Fires when a user agent surges 4x above its prior baseline.',
        severity: 'high',
        events: { actions: ['read'] },
        match: {
          anomaly: {
            window: '1h',
            by: 'user_agent',
            min_events: 4,
            baseline_multiplier: 4,
            needs_history: true,
          },
        },
        alert: { subject: ['user_agent'], title: 'User agent surge ({count} records)' },
      });
      if (!checked.ok) throw new Error('Anomaly rule invalid');
      const compiled = compileRule(checked.document, { knownLists: new Set() });
      if (!compiled.ok) throw new Error('Anomaly rule compile failed');

      // Both user agents share one target, so a target-scoped history would mix them.
      const add = (key: string, at: Date, userAgent: string) => db`
        insert into events (source, actor_kind, target_kind, target_id, at, action, outcome, user_agent, ingest_key)
        values ('northwind-prod', 'anonymous', 'site', 'northwind-portal', ${at}, 'read', 'success', ${userAgent}, ${key})`;
      for (const day of [3, 2, 1])
        await add(
          'hist-' + String(day),
          new Date(now.getTime() - day * 86_400_000),
          `${pad}SyntheticBrowser/10.0${pad}`
        );
      for (let i = 1; i <= 4; i += 1) {
        const at = new Date(now.getTime() - (10 - i) * 60_000);
        await add('live-' + String(i), at, 'SyntheticBrowser/10.0');
        await add('new-' + String(i), at, 'SyntheticClient/1.0');
      }

      const page = await db.begin((tx) =>
        evaluatePage(tx, compiled.rule, {
          after: '0',
          through: '1000',
          limit: 500,
          now,
          enabledAt: new Date(now.getTime() - 2 * 3_600_000),
        })
      );
      expect(page.alerts.map((alert) => [alert.subjectKey, alert.eventIds.length])).toEqual([
        ['ua=SyntheticBrowser/10.0', 4],
      ]);
      // The second user agent has no history of its own and must not borrow the first one's.
      expect(page.skippedNoHistory).toBe(1);
    })
  );

  it('scopes target-context SQL loading by exact (target_kind, target_id) pairs and isolates kind-only and id-only subjects', () =>
    withRuntimeTestDb(async (db) => {
      const now = new Date('2026-05-15T14:30:00Z');
      const tgtRuleDoc = validateRuleDocument({
        key: 'target_pair_scope_anomaly',
        title: 'Target pair scope anomaly',
        description: 'Target-scoped beaconing anomaly verifying SQL pair scoping.',
        severity: 'high',
        events: { actions: ['read'], where: [{ field: 'outcome', equals: 'success' }] },
        match: {
          anomaly: {
            window: '1h',
            by: 'target',
            min_events: 5,
            beaconing: { max_cv: 0.15, min_regularity: 0.7, min_intervals: 4 },
            needs_history: false,
          },
        },
        alert: { subject: ['target'], title: 'Target beacon ({count} records)' },
      });
      if (!tgtRuleDoc.ok) throw new Error('Target rule invalid');
      const compiled = compileRule(tgtRuleDoc.document, { knownLists: new Set() });
      if (!compiled.ok) throw new Error('Target rule compile failed');

      // Seed 50,005 unrelated rows sharing the SAME target_kind='storage_bucket' with a different target_id,
      // plus unrelated ('cron_job', 'other-job') and ('storage_bucket', 'orphan-id') rows before afterNoise.
      // Without exact (target_kind, target_id) pair scoping + strict kind-only/id-only clauses,
      // evaluatePage would exceed the 50,000-row cap and throw!
      await db`
        insert into events (source, actor_kind, actor_id, target_kind, target_id, at, action, outcome, ingest_key)
        select
          'northwind-prod',
          'user',
          'noise-user',
          'storage_bucket',
          'unrelated-bucket',
          ${new Date(now.getTime() - 30 * 60_000)}::timestamptz + (g * interval '10 milliseconds'),
          'read',
          'success',
          'noise-' || g::text
        from generate_series(1, 50005) as g`;
      await db`
        insert into events (source, actor_kind, actor_id, target_kind, target_id, at, action, outcome, ingest_key)
        values
          ('northwind-prod', 'system', null, 'cron_job', 'other-job', ${new Date(now.getTime() - 5 * 60_000)}, 'read', 'success', 'cron-other'),
          ('northwind-prod', 'user', 'alice', 'storage_bucket', 'orphan-id', ${new Date(now.getTime() - 5 * 60_000)}, 'read', 'success', 'bucket-orphan')`;

      const [afterNoiseRow] = await db<{ afterNoise: string }[]>`
        select max(id)::text as "afterNoise" from events`;
      const afterNoise = afterNoiseRow!.afterNoise;

      // Seed 6 evenly spaced beacon rows for ('storage_bucket', 'victim-bucket'),
      // plus kind-only ('cron_job', null) and id-only (null, 'orphan-id') beacon rows.
      for (let i = 0; i < 6; i += 1) {
        const at = new Date(now.getTime() - (10 - i) * 60_000);
        await db`
          insert into events (source, actor_kind, actor_id, target_kind, target_id, at, action, outcome, ingest_key)
          values
            ('northwind-prod', 'user', 'alice', 'storage_bucket', 'victim-bucket', ${at}, 'read', 'success', ${'victim-' + String(i)}),
            ('northwind-prod', 'system', null, 'cron_job', null, ${at}, 'read', 'success', ${'kind-only-' + String(i)}),
            ('northwind-prod', 'system', null, null, 'orphan-id', ${at}, 'read', 'success', ${'id-only-' + String(i)})`;
      }

      const [maxRow] = await db<{ maxId: string }[]>`select max(id)::text as "maxId" from events`;
      const maxId = maxRow!.maxId;

      // Evaluate ONLY the victim/kind-only/id-only rows (after afterNoise); must NOT hit the 50,000-row cap!
      const page = await db.begin((tx) =>
        evaluatePage(tx, compiled.rule, {
          after: afterNoise,
          through: maxId,
          limit: 50,
          now,
        })
      );
      expect(page.alerts.map((a) => a.subjectKey).sort()).toEqual([
        'cron_job',
        'storage_bucket:victim-bucket',
        'target:orphan-id',
      ]);
      for (const alert of page.alerts) {
        expect(alert.eventIds).toHaveLength(6);
      }
    }));
});

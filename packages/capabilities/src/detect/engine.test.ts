import { describe, expect, it } from 'vitest';
import { randomUUID } from 'node:crypto';
import { validateRuleDocument } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import { alertsSearch, readCase } from '../cases.js';
import { invokeWith } from '../invoke.js';
import { ctxFor, SYSTEM } from '../test-support.js';
import { platformRules } from './registry.js';
import { asEvent, targetSubjectKeyOf, userAgentSubjectKeyOf } from './engine.js';
import { runHunt } from './hunt.js';
import { compileRule, evaluateRule, runRuleTests } from './language.js';
import { addressInBlock, isAddress, isAddressOrBlock, networkOf } from './net.js';
import {
  ensureDetectionRows,
  evaluateNewEvents,
  refreshBaselines,
  rerunDetection,
} from './store.js';

describe('application events', () => {
  it('ships passing positive and ordinary examples for each installed rule', () => {
    const installed = platformRules();
    expect(installed.length).toBe(27);
    expect(new Set(installed.map((r) => r.key)).size).toBe(27);
    for (const rule of installed) {
      const results = runRuleTests(rule.document);
      expect(results.every((r) => r.passed)).toBe(true);
      expect(results.map((r) => r.expect)).toEqual(['fire', 'no_fire']);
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
      expect(await db`select count(*)::int n from detection_versions`).toEqual([{ n: 27 }]);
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
});

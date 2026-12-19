import { randomUUID } from 'node:crypto';
import { PROVIDER_FRESH_MS, untrusted } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, it, expect } from 'vitest';
import { invokeWith } from './invoke.js';
import { overviewGet } from './overview.js';
import {
  providerSignals,
  providersCapabilities,
  providersHistory,
  providersList,
} from './providers.js';
import { detectionSource, recordedSignals, sourcesCapabilities, sourcesList } from './sources.js';
import { ctxFor, expectCode, NOW, tokenActor } from './test-support.js';

const registry = [...providersCapabilities, ...sourcesCapabilities];
const read = tokenActor(randomUUID(), ['read']);
const writeOnly = tokenActor(randomUUID(), ['run']);
const id = (p: string) => 'provider-' + p + '-' + randomUUID().replaceAll('-', '').slice(0, 16);
const later = new Date(NOW.getTime() + 16 * 60_000);

describe('source coverage', () => {
  it('validates read scopes and strict filters, including the empty installation', () =>
    withRuntimeTestDb(async (db) => {
      for (const entry of registry) {
        expect(await invokeWith(registry, ctxFor(db, read), entry.name, {})).toMatchObject(
          entry.name === 'sources.monitor' ? { sources: [] } : { items: [] }
        );
        await expectCode(invokeWith(registry, ctxFor(db, writeOnly), entry.name, {}), 'forbidden');
        await expectCode(
          invokeWith(registry, ctxFor(db, read), entry.name, { extra: 1 }),
          'invalid_input'
        );
      }
      for (const bad of [{ provider: 'unsupported' }, { limit: 0 }, { limit: 101 }])
        await expectCode(
          invokeWith(registry, ctxFor(db, read), 'providers.history', bad),
          'invalid_input'
        );
    }));

  it('retains only aggregate counts for reports that match the full observed revision', () =>
    withRuntimeTestDb(async (db) => {
      const commit = 'a'.repeat(40);
      const previous = 'b'.repeat(40);
      const netlify = id('netlify');
      const secretLabel = 'omitted-workspace-name';
      await db`insert into provider_feeds(source,provider,label,configured,created_at,next_attempt_at,
        lease_id,last_ok_at,collected_through,deployment_state,commit_sha,previous_sha)
        values (${netlify},'netlify','Website',true,${NOW},${NOW},gen_random_uuid(),${NOW},${NOW},'published',${commit},${previous})`;
      await db`insert into intake_reports(digest,repository,workspace,branch,channel,format,count,duplicates,skipped,actor_kind,commit_sha)
        values (repeat('a',64),'sample',${secretLabel},'main','quality','issues',0,0,0,'system',${commit}),
          (repeat('b',64),'sample','another','main','quality','issues',0,0,0,'system',${previous})`;
      const answer = providersList.output.parse(
        await invokeWith(registry, ctxFor(db, read), 'providers.list', {})
      );
      expect(answer.items[0]).toMatchObject({
        label: untrusted('Website'),
        state: 'current',
        commit_sha: untrusted(commit),
        previous_sha: untrusted(previous),
        report_count: 1,
      });
      expect(JSON.stringify(answer)).not.toMatch(/omitted-workspace-name|lease_id|current_scope/);
      expect((await providerSignals(db, NOW)).has('deployment_published')).toBe(true);
      expect((await providerSignals(db, later)).size).toBe(0);
    }));

  it('keeps off, pending, delayed, failed, stale and retired scopes distinct', () =>
    withRuntimeTestDb(async (db) => {
      const boundary = new Date(NOW.getTime() - PROVIDER_FRESH_MS);
      const old = new Date(boundary.getTime() - 1);
      const rows = [
        { label: 'Disabled', configured: false, ok: null, cursor: null, error: null },
        { label: 'Waiting', configured: true, ok: null, cursor: null, error: null },
        { label: 'Behind', configured: true, ok: NOW, cursor: old, error: null },
        { label: 'No checkpoint', configured: true, ok: NOW, cursor: null, error: null },
        { label: 'Boundary', configured: true, ok: boundary, cursor: boundary, error: null },
        { label: 'Error', configured: true, ok: NOW, cursor: NOW, error: 'not_permitted' },
        { label: 'Late', configured: true, ok: old, cursor: NOW, error: null },
        { label: 'Retired', configured: false, ok: NOW, cursor: NOW, error: null },
      ].map((r) => ({
        label: r.label,
        configured: r.configured,
        source: id('github'),
        provider: 'github',
        current_scope: r.label !== 'Retired',
        created_at: NOW,
        next_attempt_at: NOW,
        last_ok_at: r.ok,
        collected_through: r.cursor,
        last_error: r.error,
      }));
      await db`insert into provider_feeds ${db(rows)}`;
      const result = providersList.output.parse(
        await invokeWith(registry, ctxFor(db, read), 'providers.list', {})
      );
      expect(Object.fromEntries(result.items.map((item) => [item.label.text, item.state]))).toEqual(
        {
          Disabled: 'off',
          Waiting: 'pending',
          Behind: 'delayed',
          'No checkpoint': 'pending',
          Boundary: 'current',
          Error: 'failed',
          Late: 'stale',
        }
      );
      const overview = (time: Date) =>
        invokeWith([overviewGet], ctxFor(db, read, time), 'overview.get', {});
      expect(await overview(NOW)).toMatchObject({ metrics: { feeds: 6, fresh: 1 } });
      expect(await overview(new Date(NOW.getTime() + 1))).toMatchObject({
        metrics: { feeds: 6, fresh: 0 },
      });
      expect((await providerSignals(db, NOW)).has('deployment_recorded')).toBe(true);
      expect((await providerSignals(db, new Date(NOW.getTime() + 1))).size).toBe(0);
    }));

  it('limits history to system worker summaries with optional provider and size filters', () =>
    withRuntimeTestDb(async (db) => {
      const summary = db.json({
        provider: 'stripe',
        revision_changed: false,
        error: null,
        inserted: 2,
        received: 4,
        other: 'omitted',
      });
      const failure = db.json({
        provider: 'supabase',
        revision_changed: false,
        error: 'malformed',
        inserted: 0,
        received: 0,
      });
      await db`insert into audit_log(at,actor_kind,capability,outcome,target_kind,target_id,args)
        values (${NOW},'system','providers.collect','ok','provider_feed',${id('stripe')},${summary}),
          (${later},'system','providers.collect','error','provider_feed',${id('supabase')},${failure}),
          (${later},'system','other','ok','provider_feed',${id('stripe')},${summary})`;
      const history = async (input: unknown) =>
        providersHistory.output.parse(
          await invokeWith(registry, ctxFor(db, read), 'providers.history', input)
        );
      expect((await history({})).items.map((item) => item.provider)).toEqual([
        'supabase',
        'stripe',
      ]);
      expect((await history({ limit: 1 })).items[0]?.error).toBe('malformed');
      const filtered = await history({ provider: 'stripe' });
      expect(filtered.items).toHaveLength(1);
      expect(JSON.stringify(filtered)).not.toContain('omitted');
    }));

  it('separates received activity from managed records and requires every event family of a compound rule', () =>
    withRuntimeTestDb(async (db) => {
      const rule = { key: 'role_then_export', actions: ['role_change', 'export'] };
      const old = new Date(NOW.getTime() - 25 * 3_600_000);
      await db`insert into events(at,source,actor_kind,actor_id,action,outcome,ingest_key)
        values (${NOW},'sample-one','user','author','role_change','success','one'),
          (${NOW},'sample-two','user','author','role_change','success','two'),
          (${NOW},${id('github')},'system',null,'deployment_recorded','success','managed'),
          (${NOW},'provider-github','system',null,'deployment_recorded','success','placeholder'),
          (${old},'sample-one','user','author','export','success','old'),
          (${later},'sample-one','user','author','export','success','future')`;
      expect((await recordedSignals(db, NOW)).has('deployment_recorded')).toBe(false);
      const result = sourcesList.output.parse(
        await invokeWith(registry, ctxFor(db, read), 'sources.list', {})
      );
      expect(result.items).toEqual([
        { action: 'role_change', events: '2', sources: 2, latest: NOW, recent: true },
      ]);
      expect(detectionSource(rule, await recordedSignals(db, NOW)).state).toBe('none');
      await db`insert into events(at,source,actor_kind,actor_id,action,outcome,ingest_key)
        values (${NOW},'unrelated','user','author','export','success','different_source')`;
      expect(detectionSource(rule, await recordedSignals(db, NOW)).state).toBe('none');
      await db`insert into events(at,source,actor_kind,actor_id,action,outcome,ingest_key)
        values (${NOW},'sample-one','user','author','export','success','new')`;
      expect(detectionSource(rule, await recordedSignals(db, NOW))).toEqual({
        state: 'live',
        views: ['Recorded application events'],
      });
      expect(detectionSource(rule, await recordedSignals(db, later)).state).toBe('none');
      expect(JSON.stringify(result)).not.toContain('sample-');
    }));
});

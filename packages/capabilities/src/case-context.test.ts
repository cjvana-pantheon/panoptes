import { randomUUID } from 'node:crypto';
import { assignmentSchema, CASE_CONTEXT_LIMITS as limit, evidenceSchema } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { expect, it } from 'vitest';
import { z } from 'zod';
import { casesGet } from './cases.js';
import type { Actor } from './define.js';
import { investigatorCapabilities } from './investigator.js';
import { invokeWith } from './invoke.js';
import { ctxFor, expectCode, insertAccount, insertToken, NOW, tokenActor } from './test-support.js';

const later = new Date(NOW.getTime() + 60000);
const brief = {
  summary: 'Sample draft for review',
  rationale: 'Please confirm with the owner',
  verdict: 'needs_more_data',
  evidence: [],
  next_step: 'ask_owner',
};
const listing = z.object({ items: z.array(z.object({ evidence: evidenceSchema.nullable() })) });
async function seed(db: Sql) {
  const owner = await insertAccount(db);
  const member: Actor = { kind: 'account', id: owner, scopes: ['admin'] };
  const paired = await insertToken(db, { owner, scopes: ['investigate'] });
  const actor = tokenActor(paired.id, ['investigate'], { ownerAccountId: owner });
  const id = randomUUID();
  const other = randomUUID();
  await db`insert into investigator_preferences(account_id,paired_id,enabled)
    values(${owner},${paired.id},true)`;
  await db`insert into cases(id,title,severity,written_by_kind,opened_at,updated_at,last_alert_at) values
    (${id},'Checkout exports','medium','system',${NOW},${NOW},${NOW}),
    (${other},'Another incident','critical','system',${NOW},${NOW},${NOW})`;
  await db`insert into analysis_items(kind,subject_id) values('case',${id})`;
  const call = (as: Actor, operation: string, input: object) =>
    invokeWith(investigatorCapabilities, ctxFor(db, as, later), 'investigator.' + operation, input);
  const take = async () => assignmentSchema.parse(await call(actor, 'take', { revision: 1 }));
  const finish = (run: string) => call(actor, 'finish', { id: run, brief });
  const review = (run: string) => call(member, 'review', { id: run, decision: 'accepted' });
  const request = () => call(member, 'request', { case_id: id });
  const list = async (as: Actor) =>
    listing.parse(await call(as, 'list', { case_id: id })).items[0]?.evidence;
  return {
    owner,
    id,
    other,
    actor,
    pairedId: paired.id,
    member,
    call,
    take,
    finish,
    review,
    request,
    list,
  };
}

async function related(db: Sql, s: Awaited<ReturnType<typeof seed>>) {
  const { id, other, owner } = s;
  await db`insert into identities(kind,external_id,display_name,role,attrs) values
    ('user','local-id','Jane Smith','team-owner','{"custom":"unrelated-hint"}'),
    ('api_key','local-id','unrelated-kind','ignored','{}'),
    ('user','elsewhere','unrelated-person','ignored','{}')`;
  await db`insert into detections(key,title,severity,definition,created_by)
    values ('desk_rule','Repeated exports','high','{"body":"raw-rule"}','system')`;
  await db`insert into events(ingest_key,source,at,action,outcome,actor_kind,actor_id,target_kind,target_id,attrs,ip,user_agent)
    values ('first','otlp.shop.checkout',${NOW},'export','success','admin','local-id','project','local-project',
      '{"nested":{"token":"private-payload"}}','192.0.2.10','private-agent'),
    ('second','provider-github-aaaaaaaaaaaaaaaa',${later},'read','denied','user','local-id','project','local-project',
      '{}',null,null),
    ('third','otlp.unrelated',${later},'delete','success','user','local-id',null,null,'{}',null,null)`;
  await db`insert into alerts(detection_id,case_id,severity,first_event_at,last_event_at,event_count,
    at,actor_kind,actor_id,summary,evidence,event_ids)
    select d.id, ${id},'high',${NOW},${NOW},4,${NOW},'user','local-id',
      'More exports than expected','{"private":"raw-alert"}', array[e.id,e.id,9999999]
    from detections d cross join events e where e.ingest_key='first'`;
  await db`insert into alerts(detection_id,case_id,severity,first_event_at,last_event_at,event_count,
    at,summary,event_ids) select d.id,${other},'high',${NOW},${NOW},1,${NOW},'not included',array[e.id]
    from detections d cross join events e where e.ingest_key='third'`;
  await db`update cases set assignee_account_id=${owner},identity_keys=array['user:local-id'],
    evidence=jsonb_build_array(jsonb_build_object('event_ids',
    (select jsonb_agg(id) from events where ingest_key in ('first','second')), 'other','raw-case'))
    where id=${id}`;
  await db`insert into case_notes(case_id,author_kind,author_id,body,created_at) values
    (${id},'account',${owner},'Reviewed the shift roster.',${NOW}),
    (${id},'system',null,'Machine generated',${NOW}),
    (${id},'token',null,'Automation generated',${NOW}),
    (${other},'account',${owner},'Another report.',${NOW})`;
  await db`insert into case_conclusions(case_id,author_id,signed_at,reviewed_count,assessment,brief)
    values (${id},${owner},${later},3,'follow_up','Check with the team.'),
      (${other},${owner},${later},3,'expected','Other review.')`;
}

it('returns only explicitly linked, distinct activity, human decisions and usable case-local references', () =>
  withRuntimeTestDb(async (db) => {
    const s = await seed(db);
    await related(db, s);
    const { id, evidence } = await s.take();
    const context = evidence.context;
    expect(evidence.signals).toEqual([
      { minute: 0, action: 'export', actor: 'admin', outcome: 'success', count: 1 },
      { minute: 1, action: 'read', actor: 'user', outcome: 'denied', count: 1 },
    ]);
    expect(context).toMatchObject({
      title: { text: 'Checkout exports', untrusted: true },
      assigned: true,
      status: 'open',
      verdict: 'undetermined',
      opened_at: NOW.toISOString(),
      updated_at: NOW.toISOString(),
      last_alert_at: NOW.toISOString(),
      totals: {
        services: 1,
        actors: 1,
        notes: 1,
        alerts: 1,
        conclusions: 1,
        events: 2,
        reported_events: 4,
        missing_events: 1,
      },
      services: [{ name: { text: 'shop.checkout', untrusted: true }, ref: 1, events: 1 }],
      actors: [
        {
          ref: 1,
          kind: 'user',
          name: { text: 'Jane Smith', untrusted: true },
          role: { text: 'team-owner', untrusted: true },
        },
      ],
      alerts: [
        {
          rule: { text: 'Repeated exports' },
          summary: { text: 'More exports than expected' },
          state: 'new',
          event_count: 4,
          retained_events: 1,
          actor_ref: 1,
          first_event_at: NOW.toISOString(),
        },
      ],
      events: [
        {
          actor_ref: 1,
          alerts: [1],
          direct: true,
          service_ref: 1,
          provider: null,
          target_ref: 1,
          target_kind: 'project',
        },
        {
          actor_ref: 1,
          alerts: [],
          direct: true,
          service_ref: null,
          provider: 'github',
          target_ref: 1,
        },
      ],
    });
    expect(context?.omissions).toEqual(
      expect.arrayContaining(['uncited_events', 'unavailable_events', 'nonhuman_notes'])
    );
    expect(context?.timeline).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          category: 'note',
          text: { text: 'Reviewed the shift roster.', untrusted: true },
        }),
        expect.objectContaining({
          category: 'conclusion',
          state: 'follow_up',
          at: later.toISOString(),
          text: { text: 'Check with the team.', untrusted: true },
        }),
      ])
    );
    const serialized = JSON.stringify(evidence);
    for (const part of [
      s.id,
      s.other,
      s.owner,
      'unrelated',
      'Another',
      'Other review',
      'not included',
      'local-id',
      'local-project',
      'private-',
      '192.0.2',
      'raw-',
      'aaaaaaaaaaaaaaaa',
      'generated',
      'delete',
    ])
      expect(serialized).not.toContain(part);
    await db`insert into case_notes(case_id,author_kind,author_id,body)
      values(${s.other},'account',${s.owner},'Someone else')`;
    expect(await s.finish(id)).toEqual({ outcome: 'draft' });
    expect(await s.list(s.member)).toEqual(evidence);
    const token = tokenActor(randomUUID(), ['read']);
    const read = await s.list(token);
    expect(read?.signals).toEqual(evidence.signals);
    expect(read).not.toHaveProperty('context');
    const checkCase = async (as: Actor, signedIn: boolean) => {
      const detail = casesGet.output.parse(
        await invokeWith([casesGet], ctxFor(db, as, later), casesGet.name, { id: s.id })
      );
      const proposal = detail.analysis[0]?.proposals;
      expect(proposal?.untrusted).toBe(true);
      expect(JSON.parse(proposal?.text ?? '{}')).toEqual({
        brief,
        evidence: signedIn ? evidence : read,
      });
      if (!signedIn) expect(JSON.stringify(detail)).not.toContain('Check with the team.');
    };
    await checkCase(s.member, true);
    await checkCase(token, false);
    expect(await s.review(id)).toEqual({ outcome: 'accepted' });
    await checkCase(token, false);
    await s.request();
    const fresh = await s.take();
    expect(JSON.stringify(fresh.evidence)).not.toContain(brief.summary);
    expect(
      fresh.evidence.context?.timeline.some(
        (t) => t.category === 'note' && t.text?.text.includes('Codex')
      )
    ).toBe(false);
    expect(fresh.evidence.context?.totals.notes).toBe(1);
  }));

it('redacts every untrusted text channel before delivery and persistence and never archives assignment input in audit', () =>
  withRuntimeTestDb(async (db) => {
    const s = await seed(db);
    await related(db, s);
    const marked = 'sensitivefixture';
    await db`update cases set title=${'Checkout incident. Password = ' + marked} where id=${s.id}`;
    await db`update alerts set summary=${'Large batch. Bearer ' + marked} where case_id=${s.id}`;
    await db`update detections set title=${'https://example.invalid/' + marked}`;
    await db`update identities set display_name=${'contact@' + marked + '.invalid'}, role=${'sk_' + marked}
      where kind='user' and external_id='local-id'`;
    await db`insert into case_notes(case_id,author_id,author_kind,created_at,body)
      values(${s.id},${s.owner},'account',${NOW},${'Confirmed by operator. API key = ' + marked})`;
    await db`insert into case_conclusions(case_id,author_id,signed_at,reviewed_count,assessment,brief)
      values(${s.id},${s.owner},${later},4,'inconclusive',${'Please verify. cookie: ' + marked})`;
    await db`insert into events(ingest_key,source,at,action,outcome,actor_kind,actor_id,target_kind,target_id)
      values ('shield',${'otlp.sk_' + marked},${later},'read','success','api_key',${marked},${marked},${marked})`;
    await db`update cases set timeline=jsonb_build_array(jsonb_build_object('event_id',
      (select id from events where ingest_key='shield'))) where id=${s.id}`;
    const { id, evidence } = await s.take();
    const ctx = evidence.context;
    expect(ctx?.title?.text).toBe('Checkout incident. [redacted]');
    expect(ctx?.alerts[0]).toMatchObject({
      rule: null,
      summary: { text: 'Large batch. [redacted]' },
    });
    expect(ctx?.actors.every((a) => !a.name && !a.role)).toBe(true);
    expect(ctx?.services.some((service) => service.name === null)).toBe(true);
    expect(ctx?.timeline.flatMap((t) => t.text?.text ?? [])).toEqual(
      expect.arrayContaining(['Confirmed by operator. API [redacted]', 'Please verify. [redacted]'])
    );
    expect(ctx?.redacted).toBe(true);
    expect(ctx?.omissions).toEqual(
      expect.arrayContaining(['sensitive_text', 'unrecognized_target'])
    );
    expect(JSON.stringify(evidence)).not.toContain(marked);
    expect(await s.finish(id)).toEqual({ outcome: 'draft' });
    const [proposal] = await db`select proposals from analysis_items where subject_id=${s.id}`;
    expect(proposal?.proposals).toEqual({ brief, evidence });
    expect(JSON.stringify(proposal)).not.toContain(marked);
    const audit = JSON.stringify(
      await db`select args from audit_log where capability like 'investigator.%'`
    );
    for (const part of [marked, 'Checkout', 'Confirmed by operator', brief.summary])
      expect(audit).not.toContain(part);
  }));

it('keeps credentials in model replies out of proposals, review notes, summaries and audits', () =>
  withRuntimeTestDb(async (db) => {
    const s = await seed(db);
    const task = await s.take();
    const marker = 'credentialfixture';
    const output = {
      ...brief,
      summary: 'Team confirmed the export. Token: ' + marker,
      rationale: 'Review the volume at 11:30 UTC. https://example.invalid/' + marker,
    };
    expect(await s.call(s.actor, 'finish', { id: task.id, brief: output })).toEqual({
      outcome: 'draft',
    });
    const [proposal] =
      await db`select proposals, conclusion from analysis_items where subject_id=${s.id}`;
    expect(proposal?.proposals).toMatchObject({
      brief: {
        summary: 'Team confirmed the export. [redacted]',
        rationale: 'Review the volume at 11:30 UTC. [redacted]',
      },
    });
    expect(JSON.stringify(proposal)).not.toContain(marker);
    expect(await s.review(task.id)).toEqual({ outcome: 'accepted' });
    const [note] = await db`select body from case_notes where case_id=${s.id}`;
    expect(note?.body).toContain('Team confirmed the export. [redacted]');
    expect(JSON.stringify(note)).not.toContain(marker);
    expect(JSON.stringify(await db`select args from audit_log`)).not.toContain(marker);
  }));

it('requeues an unusable model reply without leaving an empty draft or publishing a verdict', () =>
  withRuntimeTestDb(async (db) => {
    const s = await seed(db);
    const task = await s.take();
    const result = await s.call(s.actor, 'finish', {
      id: task.id,
      brief: { ...brief, rationale: 'Authorization: Bearer syntheticfixture' },
    });
    expect(result).toEqual({ outcome: 'failed' });
    expect(await db`select outcome,failure from investigator_runs where id=${task.id}`).toEqual([
      { outcome: 'failed', failure: 'invalid' },
    ]);
    expect(
      await db`select state, proposals, conclusion from analysis_items where subject_id=${s.id}`
    ).toEqual([{ state: 'queued', proposals: {}, conclusion: null }]);
    expect(await s.list(s.member)).toBeNull();
    expect(await db`select body from case_notes where case_id=${s.id}`).toHaveLength(0);
    expect(JSON.stringify(await db`select args from audit_log`)).not.toContain('syntheticfixture');
  }));

it('denies broader and unpaired roles, paused and obsolete reservations, and leaves legacy proposals readable', () =>
  withRuntimeTestDb(async (db) => {
    const s = await seed(db);
    for (const actor of [
      s.member,
      tokenActor(randomUUID(), ['admin']),
      tokenActor(randomUUID(), ['read']),
      tokenActor(randomUUID(), ['investigate'], { ownerAccountId: s.owner }),
      tokenActor(s.pairedId, ['investigate', 'read'], { ownerAccountId: s.owner }),
    ])
      await expectCode(s.call(actor, 'take', { revision: 1 }), 'forbidden');
    await db`update investigator_preferences set enabled=false`;
    expect(await s.call(s.actor, 'take', { revision: 1 })).toBeNull();
    await db`update investigator_preferences set enabled=true`;
    expect(await s.call(s.actor, 'take', { revision: 2 })).toBeNull();
    const first = await s.take();
    expect(first.evidence).toMatchObject({
      signals: [],
      events: 0,
      alerts: 0,
      context: {
        alerts: [],
        services: [],
        actors: [],
        events: [],
        redacted: false,
        truncated: false,
        omissions: [],
      },
    });
    const otherOwner = await insertAccount(db);
    const otherRunner = await insertToken(db, { owner: otherOwner, scopes: ['investigate'] });
    await db`insert into investigator_preferences(account_id,paired_id,enabled)
      values(${otherOwner},${otherRunner.id},true)`;
    const otherActor = tokenActor(otherRunner.id, ['investigate'], { ownerAccountId: otherOwner });
    await expectCode(s.call(otherActor, 'finish', { id: first.id, brief }), 'conflict');
    expect(await s.finish(first.id)).toEqual({ outcome: 'draft' });
    await db`update analysis_items set proposals=proposals #- '{evidence,context}' where subject_id=${s.id}`;
    const legacy = await s.list(s.member);
    expect(legacy).toEqual({
      severity: 'medium',
      alerts: 0,
      events: 0,
      signals: [],
      truncated: false,
    });
  }));

it('invalidates masked edits on finish, changed identity labels and new conclusions before review', () =>
  withRuntimeTestDb(async (db) => {
    const s = await seed(db);
    await related(db, s);
    await db`update alerts set summary='Cookie: syntheticone' where case_id=${s.id}`;
    const initial = await s.take();
    await db`update alerts set summary='Cookie: synthetictwo' where case_id=${s.id}`;
    expect(await s.finish(initial.id)).toEqual({ outcome: 'stale' });
    const retry = await s.take();
    expect(retry.evidence).toEqual(initial.evidence);
    expect(await s.finish(retry.id)).toEqual({ outcome: 'draft' });
    await db`update identities set role='Support' where kind='user' and external_id='local-id'`;
    expect(await s.review(retry.id)).toEqual({ outcome: 'stale' });
    await s.request();
    const next = await s.take();
    expect(await s.finish(next.id)).toEqual({ outcome: 'draft' });
    await db`insert into case_conclusions(case_id,author_id,signed_at,reviewed_count,assessment,brief)
      values(${s.id},${s.owner},${later},7,'inconclusive','Further review needed.')`;
    expect(await s.review(next.id)).toEqual({ outcome: 'stale' });
    expect(
      await db`select id from case_notes where body like 'Reviewed Codex draft%'`
    ).toHaveLength(0);
  }));

it('bounds large cases and flags unavailable or unsupported evidence without discarding revision changes outside the sample', () =>
  withRuntimeTestDb(async (db) => {
    const s = await seed(db);
    await db`insert into events(ingest_key,source,at,action,outcome,actor_kind,actor_id)
      select 'test'||n,'otlp.team-'||n,${NOW}::timestamptz+n*interval '1 minute',
      case when n=60 then 'custom_action' else 'read' end,'success','user','test-user-'||n
      from generate_series(1,60) n`;
    await db`insert into detections(key,title,severity,definition,created_by)
      values ('sample','High volume','high','{}','system')`;
    await db`insert into alerts(detection_id,case_id,at,severity,first_event_at,last_event_at,event_count,event_ids)
      select d.id,${s.id},e.at,'high',e.at,e.at,1,array[e.id] from detections d cross join events e`;
    await db`insert into case_notes(case_id,author_id,author_kind,created_at,body)
      select ${s.id},${s.owner},'account',${later}::timestamptz+interval '2 days',
        repeat('Checked the shift report. ',100)||' secret=masked' from generate_series(1,35)`;
    await db`insert into case_conclusions(case_id,author_id,signed_at,reviewed_count,assessment,brief)
      values(${s.id},${s.owner},${NOW},1,'inconclusive','Awaiting confirmation.')`;
    const active = await s.take();
    const ctx = active.evidence.context;
    expect(active.evidence.signals).toHaveLength(50);
    expect(active.evidence.truncated).toBe(true);
    expect(ctx?.totals).toMatchObject({
      events: 59,
      alerts: 60,
      services: 59,
      actors: 59,
      notes: 35,
    });
    expect(ctx?.services).toHaveLength(limit.services);
    expect(ctx?.actors).toHaveLength(limit.actors);
    expect(ctx?.alerts).toHaveLength(limit.alerts);
    expect(ctx?.events).toHaveLength(limit.events);
    expect(ctx?.timeline).toHaveLength(limit.timeline);
    expect(ctx?.timeline[0]).toMatchObject({
      category: 'conclusion',
      text: { text: 'Awaiting confirmation.' },
    });
    expect(ctx?.timeline.every((t) => (t.text?.text.length ?? 0) <= limit.note)).toBe(true);
    expect(ctx?.truncated).toBe(true);
    expect(ctx?.omissions).toEqual(
      expect.arrayContaining([
        'timeline_limit',
        'actor_limit',
        'service_limit',
        'event_limit',
        'alert_limit',
        'signal_limit',
        'text_limit',
        'unsupported_action',
      ])
    );
    const serialized = JSON.stringify(active.evidence);
    expect(serialized).not.toContain('masked');
    expect(serialized).not.toContain('custom_action');
    expect(serialized.length).toBeLessThan(64000);
    await db`update alerts set summary='Different' where id=(select id from alerts order by at limit 1)`;
    expect(await s.finish(active.id)).toEqual({ outcome: 'stale' });
  }));

it('preserves extended security_monitor target kinds without unrecognized_target omission', () =>
  withRuntimeTestDb(async (db) => {
    const s = await seed(db);
    await db`insert into detections(key,title,severity,definition,created_by)
      values ('target_rule','Target monitoring','high','{}','system')`;
    const targetKinds = [
      ['share_family', 'budget', 'share_not_found'],
      ['webhook_provider', 'stripe', 'webhook_failed'],
      ['cron_job', 'nightly_cleanup', 'cron_job_changed'],
      ['db_table', 'public.invoices', 'catalog_rls_disabled'],
      ['db_function', 'public.check_access', 'catalog_definer_unpinned'],
    ] as const;
    for (const [idx, [targetKind, targetId, action]] of targetKinds.entries()) {
      await db`
        insert into events(ingest_key,source,at,action,outcome,actor_kind,actor_id,target_kind,target_id)
        values (${'tgt-' + String(idx)}, 'monitor-staging', ${new Date(NOW.getTime() + idx * 1000)},
                ${action}, 'failure', 'system', null, ${targetKind}, ${targetId})`;
    }
    await db`
      insert into alerts(detection_id,case_id,at,severity,first_event_at,last_event_at,event_count,event_ids)
      select d.id, ${s.id}, ${NOW}, 'high', ${NOW}, ${later}, 5,
             (select array_agg(id order by id) from events where ingest_key like 'tgt-%')
      from detections d where d.key = 'target_rule'`;
    const assigned = await s.take();
    const ctx = assigned.evidence.context;
    expect(ctx?.omissions).not.toContain('unrecognized_target');
    expect(ctx?.events.map((e) => e.target_kind)).toEqual([
      'share_family',
      'webhook_provider',
      'cron_job',
      'db_table',
      'db_function',
    ]);
    expect(ctx?.events.every((e) => e.target_ref !== null)).toBe(true);
  }));

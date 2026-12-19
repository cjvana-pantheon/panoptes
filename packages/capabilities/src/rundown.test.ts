import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { expect, it } from 'vitest';
import { z } from 'zod';
import type { Actor } from './define.js';
import { intakeCapabilities } from './intake.js';
import { invokeWith } from './invoke.js';
import { readRundown, rundownList, rundownQuery } from './rundown.js';
import {
  NOW,
  SYSTEM,
  adversarialCursors,
  ctxFor,
  expectCode,
  insertAccount,
  tokenActor,
} from './test-support.js';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const ago = (ms: number, from = NOW) => new Date(from.getTime() - ms);
const page = rundownList.output;
type Page = z.infer<typeof page>;

function list(db: Sql, actor: Actor, input: object = {}, at = NOW): Promise<Page> {
  return invokeWith([rundownList], ctxFor(db, actor, at), 'rundown.list', input).then((value) =>
    page.parse(value)
  );
}

async function seed(db: Sql) {
  const admin = await insertAccount(db);
  const member = await insertAccount(db, { role: 'member' });
  const [asset] = await db<{ id: string }[]>`
    insert into assets(key,kind,name) values('repo:lantern/shop','repo','lantern/shop') returning id`;
  const [detection] = await db<{ id: string }[]>`
    insert into detections(key,title,severity,definition,created_by)
    values('sign_in_pattern','Sign-in pattern','medium','{}','system') returning id`;
  if (!asset || !detection) throw new Error('the fixture was not inserted');
  let count = 0;
  async function finding(
    title: string,
    severity: string,
    seenAgo: number,
    extra: { status?: string; owner?: string; id?: string } = {}
  ): Promise<string> {
    count += 1;
    const [row] = await db<{ id: string }[]>`
      insert into findings(id,asset_id,fingerprint,source,rule_id,severity,title,status,owner_account_id,
        first_seen_at,last_seen_at)
      values(coalesce(${extra.id ?? null}::uuid,gen_random_uuid()),${asset?.id ?? ''},${'fp-' + count},
        'scanner','ci:rule',${severity},${title},${extra.status ?? 'open'},${extra.owner ?? null},
        ${ago(seenAgo)},${ago(seenAgo)})
      returning id`;
    if (!row) throw new Error('the finding was not inserted');
    return row.id;
  }
  async function alert(
    severity: string,
    state: string,
    atAgo: number,
    caseId: string | null = null
  ): Promise<string> {
    const [row] = await db<{ id: string }[]>`
      insert into alerts(detection_id,case_id,at,severity,state,first_event_at,last_event_at)
      values(${detection?.id ?? ''},${caseId},${ago(atAgo)},${severity},${state},${ago(atAgo)},${ago(atAgo)})
      returning id`;
    if (!row) throw new Error('the alert was not inserted');
    return row.id;
  }
  async function incident(
    title: string,
    severity: string,
    openedAgo: number,
    extra: { status?: string; owner?: string } = {}
  ): Promise<string> {
    const [row] = await db<{ id: string }[]>`
      insert into cases(title,severity,status,opened_at,written_by_kind,assignee_account_id)
      values(${title},${severity},${extra.status ?? 'open'},${ago(openedAgo)},'system',${extra.owner ?? null})
      returning id`;
    if (!row) throw new Error('the case was not inserted');
    return row.id;
  }
  return { admin, member, finding, alert, incident };
}

const reader: Actor = tokenActor('00000000-0000-4000-8000-0000000000a1', ['read']);

it('ranks open findings, alerts and cases into three segments and never lists closed work', () =>
  withRuntimeTestDb(async (db) => {
    const { member, finding, alert, incident } = await seed(db);
    // Default deadlines: critical 7 days, high 30, medium 90, low 180 from the opening time.
    const overdueCritical = await finding('Share links skip a check', 'critical', 10 * DAY);
    const critical = await finding('Public bucket lists files', 'critical', DAY, { owner: member });
    const overdueHigh = await finding('Signing key in history', 'high', 31 * DAY, {
      owner: member,
    });
    const newAlert = await alert('medium', 'new', 2 * HOUR);
    const high = await finding('Parser with a known flaw', 'high', DAY, { owner: member });
    const dueSoon = await finding('Table without row rules', 'medium', 85 * DAY, { owner: member });
    // Eight days from its deadline: one day outside This week.
    const nextWeek = await finding('Cron job with a wide role', 'medium', 82 * DAY, {
      owner: member,
    });
    const openCase = await incident('Unusual exports', 'medium', HOUR);
    const watched = await alert('low', 'investigating', 3 * HOUR);
    // Two findings that tie on every ordering field: the id decides.
    const tieA = await finding('Stale preview site', 'low', 5 * DAY, {
      owner: member,
      id: '00000000-0000-4000-8000-00000000000a',
    });
    const tieB = await finding('Links without expiry', 'low', 5 * DAY, {
      owner: member,
      id: '00000000-0000-4000-8000-00000000000b',
    });
    // None of these may appear.
    await finding('Already fixed', 'critical', 20 * DAY, { status: 'fixed' });
    await finding('Suppressed as a false positive', 'critical', 20 * DAY, {
      status: 'false_positive',
    });
    await finding('Accepted risk', 'high', 40 * DAY, { status: 'accepted_risk' });
    await incident('Closed case', 'critical', 30 * DAY, { status: 'closed' });
    await alert('critical', 'closed', 4 * HOUR);
    // An alert that belongs to an open case is listed once, as the case.
    await alert('high', 'new', HOUR, openCase);

    const result = await list(db, reader);
    expect(result.at).toEqual(NOW);
    expect(result.items.map((item) => [item.rank, item.segment, item.kind, item.id])).toEqual([
      [1, 'act_now', 'finding', overdueCritical],
      [2, 'act_now', 'finding', overdueHigh],
      [3, 'act_now', 'finding', critical],
      [4, 'act_now', 'alert', newAlert],
      [5, 'this_week', 'finding', high],
      [6, 'this_week', 'finding', dueSoon],
      [7, 'watching', 'finding', nextWeek],
      [8, 'watching', 'case', openCase],
      [9, 'watching', 'finding', tieA],
      [10, 'watching', 'finding', tieB],
      [11, 'watching', 'alert', watched],
    ]);
    expect(result.next_cursor).toBeNull();
    expect(result.totals).toEqual({
      open: 11,
      act_now: 4,
      this_week: 2,
      watching: 5,
      overdue: 2,
      unassigned: 2,
    });
    const byId = new Map(result.items.map((item) => [item.id, item]));
    expect(byId.get(overdueCritical)).toMatchObject({
      why: ['Overdue by 3 days', 'Critical severity', 'No owner'],
      reasons: ['overdue', 'critical', 'no_owner'],
      overdue: true,
      severity: 'critical',
      status: 'open',
      source: 'scanner',
      owner_account_id: null,
      owner_name: null,
      owner_inactive: false,
      path: null,
      title: { text: 'Share links skip a check', untrusted: true },
    });
    expect(byId.get(overdueHigh)?.why).toEqual(['Overdue by 1 day', 'High severity']);
    expect(byId.get(critical)).toMatchObject({
      why: ['Critical severity', 'Due in 6 days'],
      owner_account_id: member,
      owner_name: { text: 'Person', untrusted: true },
      overdue: false,
    });
    expect(byId.get(newAlert)).toMatchObject({
      why: ['New alert, not triaged'],
      reasons: ['untriaged'],
      status: 'new',
      due_at: null,
      source: null,
      title: { text: 'Sign-in pattern', untrusted: true },
    });
    expect(byId.get(high)?.why).toEqual(['High severity']);
    expect(byId.get(dueSoon)?.why).toEqual(['Due in 5 days']);
    // A case with no owner says so. That alone does not move it out of Watching.
    expect(byId.get(openCase)).toMatchObject({
      segment: 'watching',
      why: ['No owner', 'Due in 89 days'],
      reasons: ['no_owner', 'due_later'],
    });
    expect(byId.get(watched)?.why).toEqual(['Under investigation']);
    expect(byId.get(tieA)?.why).toEqual(['Due in 175 days']);
  }));

it('pages through the ranking with a cursor and refuses a cursor it did not write', () =>
  withRuntimeTestDb(async (db) => {
    const { finding, alert, incident } = await seed(db);
    for (const severity of ['critical', 'high', 'medium', 'low', 'info'])
      await finding('Finding ' + severity, severity, 2 * DAY);
    await alert('high', 'new', HOUR);
    await incident('Open case', 'low', DAY);
    const whole = await list(db, reader);
    expect(whole.items).toHaveLength(7);
    const seen: Page['items'] = [];
    let cursor: string | undefined;
    let pages = 0;
    do {
      const part: Page = await list(db, reader, { limit: 3, ...(cursor ? { cursor } : {}) });
      expect(part.totals).toEqual(whole.totals);
      seen.push(...part.items);
      cursor = part.next_cursor ?? undefined;
      pages += 1;
    } while (cursor !== undefined && pages < 10);
    expect(pages).toBe(3);
    expect(seen).toEqual(whole.items);
    expect(seen.map((item) => item.rank)).toEqual([1, 2, 3, 4, 5, 6, 7]);
    for (const bad of adversarialCursors())
      await expectCode(list(db, reader, { cursor: bad }), 'invalid_input');
  }));

it('moves a finding to Act now once its deadline passes, and keeps one instant across pages', () =>
  withRuntimeTestDb(async (db) => {
    const { member, finding } = await seed(db);
    // A high finding due one hour after NOW, and a medium one far from its deadline.
    const soon = await finding('Due within the hour', 'high', 30 * DAY - HOUR, { owner: member });
    const later = await finding('Due much later', 'medium', DAY, { owner: member });
    const before = await list(db, reader);
    expect(before.items.map((item) => [item.id, item.segment, item.why])).toEqual([
      [soon, 'this_week', ['High severity', 'Due in 1 hour']],
      [later, 'watching', ['Due in 89 days']],
    ]);
    expect(before.totals).toMatchObject({ act_now: 0, this_week: 1, overdue: 0 });
    const after = await list(db, reader, {}, new Date(NOW.getTime() + 2 * HOUR));
    expect(after.items[0]).toMatchObject({
      id: soon,
      segment: 'act_now',
      overdue: true,
      why: ['Overdue by 1 hour', 'High severity'],
    });
    expect(after.totals).toMatchObject({ act_now: 1, this_week: 0, overdue: 1 });
    // A read that continues with a cursor keeps the instant of its first page.
    const first = await list(db, reader, { limit: 1 });
    expect(first.next_cursor).not.toBeNull();
    const second = await list(
      db,
      reader,
      { limit: 1, cursor: first.next_cursor },
      new Date(NOW.getTime() + 2 * HOUR)
    );
    expect(second.at).toEqual(NOW);
    expect(second.items).toMatchObject([{ id: later, rank: 2, segment: 'watching' }]);
    expect(second.totals).toEqual(before.totals);
  }));

it('reports the owner as the desk does elsewhere and marks the work of the caller', () =>
  withRuntimeTestDb(async (db) => {
    const { member, finding, incident } = await seed(db);
    const gone = await insertAccount(db, { disabled: true });
    const mine = await finding('Assigned to the caller', 'low', DAY, { owner: member });
    const held = await finding('Held by a suspended owner', 'low', DAY, { owner: gone });
    const caseMine = await incident('Case for the caller', 'low', DAY, { owner: member });
    const actor: Actor = { kind: 'account', id: member, scopes: ['read', 'triage', 'run'] };
    const result = await list(db, actor);
    const byId = new Map(result.items.map((item) => [item.id, item]));
    expect(byId.get(mine)).toMatchObject({ mine: true, owner_inactive: false });
    expect(byId.get(caseMine)).toMatchObject({ mine: true, owner_account_id: member });
    expect(byId.get(held)).toMatchObject({
      mine: false,
      owner_account_id: gone,
      owner_inactive: true,
      owner_name: null,
      reasons: ['inactive_owner', 'due_later'],
      why: ['Owner is inactive', 'Due in 179 days'],
    });
    expect(result.totals.unassigned).toBe(1);
    expect((await list(db, SYSTEM)).items.every((item) => !item.mine)).toBe(true);
  }));

it('names the repository and workspace of a finding from its latest report', () =>
  withRuntimeTestDb(async (db) => {
    const source = {
      repository: 'lantern/shop',
      branch: 'main',
      workspace: 'apps/checkout',
      commit_sha: 'b'.repeat(40),
      report: JSON.stringify({
        format: 'issues-v1',
        tool: 'Form audit',
        issues: [
          {
            rule: 'field-label',
            line: 12,
            path: 'src/form.tsx',
            severity: 'high',
            fingerprint: 'a',
          },
        ],
      }),
    };
    const ctx = ctxFor(db, SYSTEM);
    const preview = z
      .object({ digest: z.string() })
      .parse(await invokeWith(intakeCapabilities, ctx, 'intake.preview', source));
    await invokeWith(intakeCapabilities, ctx, 'intake.apply', {
      ...source,
      digest: preview.digest,
    });
    const result = await list(db, reader);
    expect(result.items).toMatchObject([
      {
        kind: 'finding',
        repository: { text: 'lantern/shop', untrusted: true },
        workspace: { text: 'apps/checkout', untrusted: true },
      },
    ]);
    expect(result.coverage).toEqual({ workspaces: 1, feeds: 0, feeds_fresh: 0 });
  }));

it('needs the read scope, takes no unknown input and leaves alerts out for a caller without them', () =>
  withRuntimeTestDb(async (db) => {
    const { finding, alert, incident } = await seed(db);
    await finding('Open finding', 'high', DAY);
    const openCase = await incident('Open case', 'medium', DAY);
    await alert('critical', 'new', HOUR);
    await alert('high', 'new', HOUR, openCase);
    await expectCode(
      list(db, tokenActor('00000000-0000-4000-8000-0000000000a2', ['triage', 'run'])),
      'forbidden'
    );
    await expectCode(list(db, reader, { segment: 'act_now' }), 'invalid_input');
    expect((await list(db, reader)).items.map((item) => item.kind)).toEqual([
      'alert',
      'finding',
      'case',
    ]);
    // Every caller that holds read may read alerts today. The reader still takes the answer as
    // an argument, so a caller without alerts gets no alert row and no alert in any total.
    const without = await db.begin((tx) =>
      readRundown(tx, { at: NOW, me: null, alerts: false, limit: 50 })
    );
    expect(without.items.map((item) => item.kind)).toEqual(['finding', 'case']);
    expect(without.totals).toMatchObject({ open: 2, act_now: 0 });
    const withAlerts = await db.begin((tx) =>
      readRundown(tx, { at: NOW, me: null, alerts: true, limit: 50 })
    );
    expect(withAlerts.totals).toMatchObject({ open: 3, act_now: 1 });
  }));

it('enriches findings with stepped attack paths and surfaces standalone high-impact open chains', () =>
  withRuntimeTestDb(async (db) => {
    const { member, finding } = await seed(db);
    const plainHigh = await finding('Plain high finding', 'high', DAY, { owner: member });
    const linkedHigh = await finding('JWT check off on verify-share', 'high', DAY, {
      owner: member,
    });

    const [entryNode] = await db<{ id: string }[]>`
      insert into graph_nodes(kind,key,label,source,natural_key,repo,branch)
      values('entry','lantern/shop|main|entry:anonymous','An anonymous visitor','code',
             'lantern/shop|entry:anonymous','lantern/shop','main') returning id`;
    const [fnNode] = await db<{ id: string }[]>`
      insert into graph_nodes(kind,key,label,source,natural_key,repo,branch)
      values('edge_function','lantern/shop|main|edge_function:verify-share','verify-share','code',
             'lantern/shop|edge_function:verify-share','lantern/shop','main') returning id`;
    const [roleNode] = await db<{ id: string }[]>`
      insert into graph_nodes(kind,key,label,source,natural_key,repo,branch)
      values('role','lantern/shop|main|role:service_role','service_role','code',
             'lantern/shop|role:service_role','lantern/shop','main') returning id`;
    const [tableNode] = await db<{ id: string }[]>`
      insert into graph_nodes(kind,key,label,source,natural_key,repo,branch)
      values('table','lantern/shop|main|table:public.billing_accounts','public.billing_accounts','code',
             'lantern/shop|table:public.billing_accounts','lantern/shop','main') returning id`;
    if (!entryNode || !fnNode || !roleNode || !tableNode) throw new Error('graph fixture failed');

    const linkedSteps = [
      {
        kind: 'may_call',
        from: 'entry:anonymous',
        to: 'edge_function:verify-share',
        from_id: entryNode.id,
        to_id: fnNode.id,
        finding_ids: [linkedHigh],
      },
      {
        kind: 'acts_as',
        from: 'edge_function:verify-share',
        to: 'role:service_role',
        from_id: fnNode.id,
        to_id: roleNode.id,
        finding_ids: [],
      },
      {
        kind: 'may_write',
        from: 'role:service_role',
        to: 'table:public.billing_accounts',
        from_id: roleNode.id,
        to_id: tableNode.id,
        finding_ids: [],
      },
      { kind: 'target', from: null, to: 'table:public.billing_accounts', finding_ids: [] },
    ];
    const [linkedChain] = await db<{ id: string }[]>`
      insert into chains(key,entry_node,target_node,path,score,status,repo,branch,kind,rule,severity,
                         title,steps,first_seen_at,last_seen_at,live_state)
      values('lantern/shop|main|path|linked',${entryNode.id},${tableNode.id},'[]'::jsonb,8.5,'open',
             'lantern/shop','main','combination','jwt-off-service-role-target','high',
             'Anonymous caller reaches billing accounts',${db.json(linkedSteps)}::jsonb,
             ${ago(2 * HOUR)},${ago(HOUR)},'confirmed')
      returning id`;

    // Standalone high-impact open chain (no active finding carrying it) surfaces directly.
    const standaloneSteps = [
      {
        kind: 'may_call',
        from: 'entry:anonymous',
        to: 'edge_function:verify-share',
        from_id: entryNode.id,
        to_id: fnNode.id,
        finding_ids: [],
      },
      {
        kind: 'may_write',
        from: 'edge_function:verify-share',
        to: 'table:public.billing_accounts',
        from_id: fnNode.id,
        to_id: tableNode.id,
        finding_ids: [],
      },
    ];
    const [standaloneChain] = await db<{ id: string }[]>`
      insert into chains(key,entry_node,target_node,path,score,status,repo,branch,kind,rule,severity,
                         title,steps,first_seen_at,last_seen_at,live_state)
      values('lantern/shop|main|path|standalone',${entryNode.id},${tableNode.id},'[]'::jsonb,9.0,'open',
             'lantern/shop','main','path','path','critical',
             'Anonymous visitor reaches public.billing_accounts',${db.json(standaloneSteps)}::jsonb,
             ${ago(HOUR)},${ago(HOUR)},'not_checked')
      returning id`;

    // Contradicted, accepted and medium chains do not surface standalone.
    await db`
      insert into chains(key,entry_node,target_node,path,score,status,repo,branch,kind,rule,severity,
                         title,steps,first_seen_at,last_seen_at,live_state)
      values
        ('lantern/shop|main|path|contradicted',${entryNode.id},${tableNode.id},'[]'::jsonb,9.0,'open',
         'lantern/shop','main','path','path','critical','Refuted live',${db.json(standaloneSteps)}::jsonb,
         ${ago(HOUR)},${ago(HOUR)},'contradicted'),
        ('lantern/shop|main|path|accepted',${entryNode.id},${tableNode.id},'[]'::jsonb,9.0,'accepted',
         'lantern/shop','main','path','path','critical','Accepted risk',${db.json(standaloneSteps)}::jsonb,
         ${ago(HOUR)},${ago(HOUR)},'not_checked'),
        ('lantern/shop|main|path|medium',${entryNode.id},${tableNode.id},'[]'::jsonb,4.0,'open',
         'lantern/shop','main','path','path','medium','Low impact path',${db.json(standaloneSteps)}::jsonb,
         ${ago(HOUR)},${ago(HOUR)},'not_checked')`;

    if (!linkedChain || !standaloneChain) throw new Error('chain fixture failed');

    const result = await list(db, reader);
    // Standalone critical chain and path-linked high finding are both promoted to Act now ahead of plainHigh.
    expect(result.items.map((item) => [item.kind, item.id, item.segment])).toEqual([
      ['chain', standaloneChain.id, 'act_now'],
      ['finding', linkedHigh, 'act_now'],
      ['finding', plainHigh, 'this_week'],
    ]);
    // Standalone chain does not inflate unassigned count.
    expect(result.totals).toEqual({
      open: 3,
      act_now: 2,
      this_week: 1,
      watching: 0,
      overdue: 0,
      unassigned: 0,
    });
    const byId = new Map(result.items.map((item) => [item.id, item]));
    expect(byId.get(linkedHigh)).toMatchObject({
      chain_id: linkedChain.id,
      reasons: ['attack_path', 'live_confirmed', 'high'],
      why: ['Connected to an open attack path', 'Confirmed in live catalog', 'High severity'],
      path: [
        { kind: 'entry', label: { text: 'An anonymous visitor', untrusted: true }, via: null },
        {
          kind: 'edge_function',
          label: { text: 'verify-share', untrusted: true },
          via: 'may_call',
        },
        { kind: 'role', label: { text: 'service_role', untrusted: true }, via: 'acts_as' },
        {
          kind: 'table',
          label: { text: 'public.billing_accounts', untrusted: true },
          via: 'may_write',
        },
      ],
    });
    expect(byId.get(standaloneChain.id)).toMatchObject({
      kind: 'chain',
      chain_id: standaloneChain.id,
      repository: { text: 'lantern/shop', untrusted: true },
      reasons: ['attack_path', 'critical'],
      why: ['Open attack path', 'Critical severity'],
      path: [
        { kind: 'entry', label: { text: 'An anonymous visitor', untrusted: true }, via: null },
        {
          kind: 'edge_function',
          label: { text: 'verify-share', untrusted: true },
          via: 'may_call',
        },
        {
          kind: 'table',
          label: { text: 'public.billing_accounts', untrusted: true },
          via: 'may_write',
        },
      ],
    });
    expect(byId.get(plainHigh)?.path).toBeNull();
  }));

it('boosts exploited/KEV advisories and exposure signals with closed reason codes and stable paging', () =>
  withRuntimeTestDb(async (db) => {
    const { member, finding } = await seed(db);
    const [repo] = await db<{ id: string }[]>`
      insert into repos(name,url,branches)
      values('lantern/shop','https://github.com/lantern/shop.git',array['main']) returning id`;
    const [domainAsset] = await db<{ id: string }[]>`
      insert into assets(key,kind,name) values('domain:app.lantern.test','domain','app.lantern.test')
      returning id`;
    await db`
      insert into domains(name,added_by_kind) values('app.lantern.test','system')`;
    if (!repo || !domainAsset) throw new Error('repo/domain fixture failed');

    // Plain critical (not exploited) vs medium KEV finding (exploited -> Act now + boost 0 -> ranks #1).
    const plainCritical = await finding('Unexploited critical', 'critical', DAY, { owner: member });
    const kevMedium = await finding('Exploited package flaw', 'medium', DAY, { owner: member });
    const exploitMedium = await finding('Public PoC flaw', 'medium', DAY + HOUR, { owner: member });
    const plainHigh = await finding('Unexposed high', 'high', DAY, { owner: member });
    const unrelatedMedium = await finding('Unrelated medium in repo', 'medium', DAY, {
      owner: member,
    });

    const [kevItem] = await db<{ id: string }[]>`
      insert into intel_items(key,identifiers,title,exploited,exploit_available,severity,review_state)
      values('GHSA-kev-1','["CVE-2026-0001"]'::jsonb,'Known exploited flaw',true,true,'medium','matched')
      returning id`;
    const [pocItem] = await db<{ id: string }[]>`
      insert into intel_items(key,identifiers,title,exploited,exploit_available,severity,review_state)
      values('GHSA-poc-1','["CVE-2026-0002"]'::jsonb,'Public exploit flaw',false,true,'medium','matched')
      returning id`;
    if (!kevItem || !pocItem) throw new Error('intel fixture failed');
    await db`
      insert into intel_matches(repo_id,intel_item_id,ecosystem,package,state,finding_id)
      values
        (${repo.id},${kevItem.id},'npm','edge-router','open',${kevMedium}),
        (${repo.id},${pocItem.id},'npm','xml-parse','open',${exploitMedium})`;

    // Domain exposure on a medium finding -> elevated to This week ahead of plainHigh (boost 2 vs 3).
    const [domainFinding] = await db<{ id: string }[]>`
      insert into findings(asset_id,fingerprint,source,rule_id,severity,title,status,owner_account_id,
        first_seen_at,last_seen_at)
      values(${domainAsset.id},'fp-domain-1','posture','surface:hsts','medium',
             'Missing HSTS on public domain','open',${member},${ago(DAY)},${ago(DAY)})
      returning id`;

    // CIEM overly permissive + DSPM sensitive data exposure on matching resource/path.
    const [snapshot] = await db<{ id: string }[]>`
      insert into ciem_snapshots(repo_id,branch,source) values(${repo.id},'main','repo_sql')
      returning id`;
    if (!snapshot || !domainFinding) throw new Error('exposure fixture failed');
    await db`
      insert into ciem_access_entries(snapshot_id,repo_id,branch,principal,principal_kind,
        resource_kind,resource_name,privilege,overly_permissive,source_path)
      values(${snapshot.id},${repo.id},'main','anon','role','table','public.invoices',
             'public_access',true,'supabase/migrations/010_invoices.sql')`;
    await db`
      insert into data_classifications(repo_id,resource_kind,resource_key,data_class,exposure,
        source_path)
      values(${repo.id},'table','public.invoices','financial','public',
             'supabase/migrations/010_invoices.sql')`;
    const [ciemDspmFinding] = await db<{ id: string }[]>`
      insert into findings(asset_id,fingerprint,source,rule_id,severity,title,status,owner_account_id,
        evidence,location,first_seen_at,last_seen_at)
      values((select id from assets where key='repo:lantern/shop'),'fp-ciem-dspm-1','posture',
             'panoptes:rls-off','high','Invoices table readable by anon','open',${member},
             '{"object":"public.invoices"}'::jsonb,
             '{"path":"supabase/migrations/010_invoices.sql"}'::jsonb,
             ${ago(DAY)},${ago(DAY)})
      returning id`;
    if (!ciemDspmFinding) throw new Error('ciem/dspm finding failed');

    const whole = await list(db, reader);
    // Act now: kevMedium (boost 0) ranks ahead of plainCritical (boost 3).
    // This week: ciemDspmFinding (boost 2, high) -> domainFinding & exploitMedium (boost 2, medium) -> plainHigh (boost 3).
    // Watching: unrelatedMedium (signals do NOT bleed onto unrelated findings in the same repo).
    expect(whole.items.map((item) => [item.id, item.segment])).toEqual([
      [kevMedium, 'act_now'],
      [plainCritical, 'act_now'],
      [ciemDspmFinding.id, 'this_week'],
      [exploitMedium, 'this_week'],
      [domainFinding.id, 'this_week'],
      [plainHigh, 'this_week'],
      [unrelatedMedium, 'watching'],
    ]);

    const byId = new Map(whole.items.map((item) => [item.id, item]));
    expect(byId.get(kevMedium)).toMatchObject({
      exploited: true,
      exploit_available: true,
      exposed: false,
      reasons: ['exploited'],
      why: ['Known exploited (KEV)'],
    });
    expect(byId.get(exploitMedium)).toMatchObject({
      exploited: false,
      exploit_available: true,
      reasons: ['exploit_available'],
      why: ['Public exploit available'],
    });
    expect(byId.get(domainFinding.id)).toMatchObject({
      exposed: true,
      reasons: ['exposed_domain'],
      why: ['On a watched external domain'],
    });
    expect(byId.get(ciemDspmFinding.id)).toMatchObject({
      exposed: true,
      reasons: ['overly_permissive', 'sensitive_data', 'high'],
      why: ['Overly permissive access', 'Touches exposed sensitive data', 'High severity'],
    });
    expect(byId.get(unrelatedMedium)).toMatchObject({
      exploited: false,
      exploit_available: false,
      exposed: false,
      reasons: ['due_later'],
    });

    // Cursor pagination over boosted items returns the exact same sequence.
    const paged: Page['items'] = [];
    let cursor: string | undefined;
    for (let i = 0; i < 10; i += 1) {
      const part = await list(db, reader, { limit: 2, ...(cursor ? { cursor } : {}) });
      paged.push(...part.items);
      if (part.next_cursor === null) break;
      cursor = part.next_cursor;
    }
    expect(paged).toEqual(whole.items);
  }));

it('deduplicates finding_on-linked chains, escalates medium findings on critical/high chains, and tolerates malformed graph attrs', () =>
  withRuntimeTestDb(async (db) => {
    const { member, finding } = await seed(db);
    // Medium finding, not overdue, not live_confirmed -> only reaches act_now if chain_severity is respected.
    const mediumLinked = await finding('Medium config drift on public fn', 'medium', DAY, {
      owner: member,
    });
    const [entryNode] = await db<{ id: string }[]>`
      insert into graph_nodes(kind,key,label,source,natural_key,repo,branch)
      values('entry','lantern/shop|main|entry:anon','An anonymous visitor','code',
             'lantern/shop|entry:anon','lantern/shop','main') returning id`;
    const [fnNode] = await db<{ id: string }[]>`
      insert into graph_nodes(kind,key,label,source,natural_key,repo,branch)
      values('edge_function','lantern/shop|main|edge_function:export','export-fn','code',
             'lantern/shop|edge_function:export','lantern/shop','main') returning id`;
    const [targetNode] = await db<{ id: string }[]>`
      insert into graph_nodes(kind,key,label,source,natural_key,repo,branch)
      values('table','lantern/shop|main|table:public.invoices','public.invoices','code',
             'lantern/shop|table:public.invoices','lantern/shop','main') returning id`;
    const [findingNode] = await db<{ id: string }[]>`
      insert into graph_nodes(kind,key,label,attrs,source,natural_key,repo,branch)
      values('finding','lantern/shop|main|finding:med',
             'Medium config drift',${db.json({ finding_id: mediumLinked })}::jsonb,'code',
             'lantern/shop|finding:med','lantern/shop','main') returning id`;
    // Malformed non-UUID finding_id attribute must never crash the query.
    const [badFindingNode] = await db<{ id: string }[]>`
      insert into graph_nodes(kind,key,label,attrs,source,natural_key,repo,branch)
      values('finding','lantern/shop|main|finding:bad',
             'Malformed attrs',${db.json({ finding_id: 'not-a-uuid' })}::jsonb,'code',
             'lantern/shop|finding:bad','lantern/shop','main') returning id`;
    if (!entryNode || !fnNode || !targetNode || !findingNode || !badFindingNode) {
      throw new Error('graph fixture failed');
    }
    await db`
      insert into graph_edges(kind,from_node,to_node,source,repo,branch,strength)
      values
        ('finding_on',${findingNode.id},${fnNode.id},'code','lantern/shop','main',1.0),
        ('finding_on',${badFindingNode.id},${fnNode.id},'code','lantern/shop','main',1.0)`;

    // Chain has EMPTY finding_ids in steps — linked ONLY via finding_on on intermediate fnNode,
    // plus a non-UUID to_id in one step to prove the cast guard works.
    const steps = [
      {
        kind: 'may_call',
        from: 'entry:anon',
        to: 'edge_function:export',
        from_id: entryNode.id,
        to_id: fnNode.id,
        finding_ids: [],
      },
      {
        kind: 'may_read',
        from: 'edge_function:export',
        to: 'table:public.invoices',
        from_id: fnNode.id,
        to_id: 'not-a-uuid',
        finding_ids: [],
      },
    ];
    const [chain] = await db<{ id: string }[]>`
      insert into chains(key,entry_node,target_node,path,score,status,repo,branch,kind,rule,severity,
                         title,steps,first_seen_at,last_seen_at,live_state)
      values('lantern/shop|main|path|finding-on',${entryNode.id},${targetNode.id},'[]'::jsonb,8.5,'open',
             'lantern/shop','main','path','path','high',
             'Anonymous visitor reads public.invoices',${db.json(steps)}::jsonb,
             ${ago(HOUR)},${ago(HOUR)},'not_checked')
      returning id`;
    if (!chain) throw new Error('chain fixture failed');

    const result = await list(db, reader);
    // Must appear ONCE (carried by mediumLinked), NEVER duplicated as a standalone chain row,
    // and escalated to act_now via chain_severity = 'high'.
    expect(result.items).toHaveLength(1);
    expect(result.items[0]).toMatchObject({
      kind: 'finding',
      id: mediumLinked,
      segment: 'act_now',
      chain_id: chain.id,
      reasons: ['attack_path'],
    });
    expect(result.totals).toEqual({
      open: 1,
      act_now: 1,
      this_week: 0,
      watching: 0,
      overdue: 0,
      unassigned: 0,
    });
  }));

it('stays fast on realistic production scale without quadratic graph_nodes scans', () =>
  withRuntimeTestDb(async (db) => {
    const { member } = await seed(db);
    const [asset] = await db<{ id: string }[]>`
      select id from assets where key = 'repo:lantern/shop'`;
    if (!asset) throw new Error('asset missing');

    // Seed ~600 findings, ~2,400 graph_nodes, and ~60 open chains using set-based SQL.
    await db`
      insert into findings(asset_id,fingerprint,source,rule_id,severity,title,status,
        owner_account_id,first_seen_at,last_seen_at)
      select ${asset.id}, 'fp-scale-' || g, 'posture', 'panoptes:scale',
        case when g <= 20 then 'high' else 'medium' end,
        'Scale finding ' || g, 'open', ${member}, ${ago(DAY)}, ${ago(DAY)}
      from generate_series(1, 600) g`;

    const nodes = await db<{ id: string; idx: number }[]>`
      insert into graph_nodes(kind,key,label,attrs,source,natural_key,repo,branch)
      select
        case when g % 5 = 0 then 'finding' when g % 3 = 0 then 'table' else 'edge_function' end,
        'lantern/shop|main|node:' || g,
        'node-' || g,
        case when g % 5 = 0 then jsonb_build_object('finding_id', '00000000-0000-4000-8000-' || lpad(g::text, 12, '0')) else '{}'::jsonb end,
        'code',
        'lantern/shop|node:' || g,
        'lantern/shop',
        'main'
      from generate_series(1, 2400) g
      returning id, (split_part(key, ':', 2))::int as idx`;

    const firstNode = nodes[0];
    const lastNode = nodes[nodes.length - 1];
    if (!firstNode || !lastNode) throw new Error('nodes seed failed');

    await db`
      insert into chains(key,entry_node,target_node,path,score,status,repo,branch,kind,rule,severity,
                         title,steps,first_seen_at,last_seen_at,live_state)
      select
        'lantern/shop|main|chain:' || g,
        ${firstNode.id},
        ${lastNode.id},
        '[]'::jsonb,
        8.0,
        'open',
        'lantern/shop',
        'main',
        'path',
        'path',
        'high',
        'Scale attack path ' || g,
        '[]'::jsonb,
        ${ago(HOUR)},
        ${ago(HOUR)},
        'not_checked'
      from generate_series(1, 60) g`;

    const started = performance.now();
    const page = await list(db, reader, { limit: 25 });
    const elapsedMs = performance.now() - started;

    expect(page.items).toHaveLength(25);
    expect(page.totals.open).toBe(660);
    expect(elapsedMs).toBeLessThan(2000);
  }));

it('keeps low findings on medium live_confirmed chains in this_week below critical findings', () =>
  withRuntimeTestDb(async (db) => {
    const { member, finding } = await seed(db);
    const plainCritical = await finding('Critical unlinked bug', 'critical', DAY, {
      owner: member,
    });
    const lowOnMedLive = await finding('Public share RPC grant', 'low', DAY, { owner: member });
    const highOnMedLive = await finding('High bug on medium chain', 'high', DAY, { owner: member });
    const lowOnHighChain = await finding('Low bug on high chain', 'low', DAY, { owner: member });

    const [entryNode] = await db<{ id: string }[]>`
      insert into graph_nodes(kind,key,label,source,natural_key,repo,branch)
      values('entry','lantern/shop|main|entry:anon','Anonymous','code',
             'lantern/shop|entry:anon','lantern/shop','main') returning id`;
    const [targetNode] = await db<{ id: string }[]>`
      insert into graph_nodes(kind,key,label,source,natural_key,repo,branch)
      values('table','lantern/shop|main|table:public.shares','public.shares','code',
             'lantern/shop|table:public.shares','lantern/shop','main') returning id`;
    if (!entryNode || !targetNode) throw new Error('graph fixture failed');

    const stepWith = (findingId: string) => [
      {
        kind: 'may_read',
        from: 'entry:anon',
        to: 'table:public.shares',
        from_id: entryNode.id,
        to_id: targetNode.id,
        finding_ids: [findingId],
      },
    ];
    await db`
      insert into chains(key,entry_node,target_node,path,score,status,repo,branch,kind,rule,severity,
                         title,steps,first_seen_at,last_seen_at,live_state)
      values
        ('lantern/shop|main|med-live-low',${entryNode.id},${targetNode.id},'[]'::jsonb,5.0,'open',
         'lantern/shop','main','path','path','medium','Medium live share path',
         ${db.json(stepWith(lowOnMedLive))}::jsonb,${ago(HOUR)},${ago(HOUR)},'confirmed'),
        ('lantern/shop|main|med-live-high',${entryNode.id},${targetNode.id},'[]'::jsonb,5.0,'open',
         'lantern/shop','main','path','path','medium','Medium live path with high finding',
         ${db.json(stepWith(highOnMedLive))}::jsonb,${ago(HOUR)},${ago(HOUR)},'confirmed'),
        ('lantern/shop|main|high-chain',${entryNode.id},${targetNode.id},'[]'::jsonb,8.0,'open',
         'lantern/shop','main','path','path','high','High impact path',
         ${db.json(stepWith(lowOnHighChain))}::jsonb,${ago(HOUR)},${ago(HOUR)},'not_checked')`;

    const result = await list(db, reader);
    const byId = new Map(result.items.map((item) => [item.id, item]));
    expect(byId.get(lowOnMedLive)?.segment).toBe('this_week');
    expect(byId.get(lowOnMedLive)?.reasons).toContain('live_confirmed');
    expect(byId.get(plainCritical)?.segment).toBe('act_now');
    expect(byId.get(highOnMedLive)?.segment).toBe('act_now');
    expect(byId.get(lowOnHighChain)?.segment).toBe('act_now');
    expect(byId.get(plainCritical)!.rank).toBeLessThan(byId.get(lowOnMedLive)!.rank);
  }));

it('executes single-pass rundown without correlated scans on DSPM, CIEM or intel_signals at live scale', () =>
  withRuntimeTestDb(async (db, owner) => {
    const { member } = await seed(db);
    const [asset] = await db<{ id: string }[]>`
      select id from assets where key = 'repo:lantern/shop'`;
    const [repo] = await db<{ id: string }[]>`
      insert into repos(name,url,branches)
      values('lantern/shop','https://github.com/lantern/shop.git',array['main']) returning id`;
    const [snapshot] = await db<{ id: string }[]>`
      insert into ciem_snapshots(repo_id,branch,source)
      values(${repo!.id},'main','repo_sql') returning id`;
    if (!asset || !repo || !snapshot) throw new Error('scale fixture failed');

    // Mirror production-scale table sizes: ~1,000 findings, ~1,300 DSPM, ~700 CIEM, ~200 intel matches, ~2,000 intel signals.
    const findingIds = await db<{ id: string }[]>`
      insert into findings(asset_id,fingerprint,source,rule_id,severity,title,status,
        owner_account_id,evidence,location,first_seen_at,last_seen_at)
      select ${asset.id}, 'fp-perf-' || g, 'posture',
        case when g % 20 = 0 then 'ciem:grant' when g % 15 = 0 then 'dspm:pii' else 'panoptes:rule' end,
        case when g <= 15 then 'critical' when g <= 100 then 'high' else 'medium' end,
        'Perf finding ' || g, 'open', ${member},
        jsonb_build_object('table', 'public.t_' || (g % 50)),
        jsonb_build_object('path', 'supabase/migrations/' || lpad((g % 50)::text, 4, '0') || '.sql'),
        ${ago(DAY)}, ${ago(DAY)}
      from generate_series(1, 1000) g
      returning id`;

    await db`
      insert into data_classifications(repo_id,resource_kind,resource_key,data_class,exposure,source_path)
      select ${repo.id}, 'column', 'public.t_' || g || '.col_' || g,
        case when g % 3 = 0 then 'pii' else 'internal' end,
        case when g % 5 = 0 then 'public' else 'private' end,
        'supabase/migrations/' || lpad((g % 50)::text, 4, '0') || '.sql'
      from generate_series(1, 1300) g`;

    await db`
      insert into ciem_access_entries(snapshot_id,repo_id,branch,principal,principal_kind,
        resource_kind,resource_name,privilege,overly_permissive,source_path)
      select ${snapshot.id}, ${repo.id}, 'main', 'anon', 'role', 'table', 'public.t_' || (g % 200),
        'read', (g % 4 = 0), 'supabase/migrations/' || lpad((g % 50)::text, 4, '0') || '.sql'
      from generate_series(1, 700) g`;

    await db`
      insert into intel_signals(cve,kev,exploit_sources)
      select 'CVE-2026-' || lpad(g::text, 5, '0'), (g <= 25),
        case when g <= 100 then array['exploit_db']::text[] else '{}'::text[] end
      from generate_series(1, 2000) g`;

    const items = await db<{ id: string }[]>`
      insert into intel_items(key,identifiers,title,exploited,exploit_available,severity,review_state)
      select 'GHSA-perf-' || g,
        jsonb_build_array('CVE-2026-' || lpad(g::text, 5, '0')),
        'Advisory ' || g, false, false, 'high', 'matched'
      from generate_series(1, 200) g
      returning id`;

    for (let i = 0; i < 200; i += 1) {
      await db`
        insert into intel_matches(repo_id,intel_item_id,ecosystem,package,state,finding_id)
        values(${repo.id},${items[i]!.id},'npm','pkg-' || ${i},'open',${findingIds[i]!.id})`;
    }

    await owner`analyze findings, data_classifications, ciem_access_entries, intel_matches, intel_items, intel_signals, workflow_policy`;

    const planJson = await db.begin('isolation level repeatable read read only', async (tx) => {
      await tx`set local jit = off`;
      const [explained] = await tx<{ 'QUERY PLAN': unknown }[]>`
        explain (analyze, format json) ${rundownQuery(tx, NOW, true, 50)}`;
      return explained!['QUERY PLAN'] as [{ 'Execution Time': number; Plan: unknown }];
    });

    const execMs = planJson[0]['Execution Time'];
    const collectNodes = (node: unknown, out: Record<string, unknown>[] = []) => {
      if (node && typeof node === 'object') {
        const rec = node as Record<string, unknown>;
        out.push(rec);
        if (Array.isArray(rec.Plans)) {
          for (const child of rec.Plans) collectNodes(child, out);
        }
      }
      return out;
    };
    const nodes = collectNodes(planJson[0].Plan);
    const badLoops = nodes.filter(
      (n) =>
        typeof n['Relation Name'] === 'string' &&
        ['data_classifications', 'ciem_access_entries', 'intel_signals'].includes(
          n['Relation Name']
        ) &&
        Number(n['Actual Loops'] ?? 1) > 1 &&
        n['Node Type'] === 'Seq Scan'
    );
    expect(badLoops).toEqual([]);
    expect(execMs).toBeLessThan(200);

    // Also verify empty rundown returns zero totals cleanly with single-pass query.
    const empty = await list(db, reader, { limit: 10 });
    expect(empty.items).toHaveLength(10);
    expect(empty.totals.open).toBe(1000);
  }));

it('computes deployment_status in rundown.list from deployed_commits via a single materialized CTE', () =>
  withRuntimeTestDb(async (db) => {
    const { finding, alert, incident } = await seed(db);
    const prodSha = 'a'.repeat(40);
    const stagingSha = 'b'.repeat(40);
    const nextMainSha = 'c'.repeat(40);

    await db`
      insert into repos(name, url, branches, sync_state)
      values (
        'lantern/shop',
        'https://github.com/lantern/shop',
        array['main', 'staging'],
        ${db.json({
          main: { commit: prodSha, complete: true, files_skipped: 0 },
          staging: { commit: stagingSha, complete: true, files_skipped: 0 },
        })}
      )`;
    await db`
      insert into deployed_commits(repo_name, environment, commit_sha, provider, deployed_at)
      values
        ('lantern/shop', 'production', ${prodSha}, 'netlify', ${NOW}),
        ('lantern/shop', 'staging', ${stagingSha}, 'netlify', ${NOW})`;

    const prodFinding = await finding('Prod bug', 'critical', DAY);
    const stagingFinding = await finding('Staging bug', 'high', DAY);
    const unknownFinding = await finding('Unbranched bug', 'medium', DAY);
    const openAlert = await alert('medium', 'new', HOUR);
    const openCase = await incident('Case item', 'high', HOUR);

    await db`update findings set seen_on = ${db.json({ main: NOW.toISOString() })} where id = ${prodFinding}`;
    await db`update findings set seen_on = ${db.json({ staging: NOW.toISOString() })} where id = ${stagingFinding}`;

    const first = await list(db, reader, { limit: 50 });
    const byId = new Map(first.items.map((entry) => [entry.id, entry.deployment_status]));
    expect(byId.get(prodFinding)).toBe('live_in_prod');
    expect(byId.get(stagingFinding)).toBe('staging_only');
    expect(byId.get(unknownFinding)).toBe('unknown');
    expect(byId.get(openAlert)).toBe('unknown');
    expect(byId.get(openCase)).toBe('unknown');

    // Advance main ahead of prod -> prodFinding becomes ahead_of_prod.
    await db`
      update repos
      set sync_state = ${db.json({
        main: { commit: nextMainSha, complete: true, files_skipped: 0 },
        staging: { commit: stagingSha, complete: true, files_skipped: 0 },
      })}
      where name = 'lantern/shop'`;
    const second = await list(db, reader, { limit: 50 });
    const byId2 = new Map(second.items.map((entry) => [entry.id, entry.deployment_status]));
    expect(byId2.get(prodFinding)).toBe('ahead_of_prod');
    expect(byId2.get(stagingFinding)).toBe('staging_only');
  }));

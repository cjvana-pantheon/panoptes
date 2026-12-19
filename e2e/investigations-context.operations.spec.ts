import { randomUUID } from 'node:crypto';
import { assignmentSchema } from '@panoptes/core/investigator';
import type { Sql } from '@panoptes/db';
import type { Page, Locator } from '@playwright/test';
import { test, expect } from './desk.js';
import {
  call,
  demoBrief,
  demoDraft,
  human,
  pairFixture,
  seedCase,
} from './investigator-fixture.js';

const list = '**/api/v1/capabilities/investigator.list';
const review = '**/api/v1/capabilities/investigator.review';
const request = '**/api/v1/capabilities/investigator.request';
const unavailable = { status: 503, json: { error: { code: 'internal' } } };
const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true });
const disclosure = (card: Locator, name: string | RegExp) =>
  card.locator('summary').filter({ hasText: name });
const fits = (page: Page) =>
  page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth);

async function emptyCase(app: Sql, title: string) {
  const id = randomUUID();
  await app`insert into cases(id,title,severity,written_by_kind) values(${id},${title},'medium','system')`;
  await app`insert into analysis_items(kind,subject_id) values('case',${id})`;
  return id;
}

test('a member compares the draft with redacted notes, actors, services and the prior verdict', async ({
  desk,
  page,
}) => {
  const { app, accountId, owner } = desk;
  await owner`update accounts set role='member' where id=${accountId}`;
  const now = new Date();
  const { actor, revision } = await pairFixture(app, accountId, now);
  const id = await seedCase(app, 'Checkout activity', now);
  await app`insert into identities(kind,external_id,display_name,role) values('user','do-not-forward','Example operator','Release lead')`;
  await owner`update events set source='otlp.checkout.api',target_kind='project',target_id='demo-project' where action='sign_in_failed'`;
  await owner`update events set source='provider-github',target_kind='project',target_id='demo-project' where action='sign_in'`;
  await app`update alerts set actor_kind='user',actor_id='do-not-forward', summary='Activity after release.',event_count=4,rule_version=2,event_ids=array_append(event_ids,999999) where case_id=${id}`;
  await app`update cases set assignee_account_id=${accountId},verdict='suspicious',
    evidence=jsonb_build_array(jsonb_build_object('event_ids',(select jsonb_agg(id) from events where action='sign_in'))) where id=${id}`;
  await app`insert into case_notes(case_id,author_kind,author_id,body) values
    (${id},'account',${accountId},'The release team reported a delay. https://example.invalid/omitted'),
    (${id},'system',null,'Automated reminder.')`;
  await app`insert into case_conclusions(case_id,author_id,signed_at,reviewed_count,assessment,brief)
    values (${id},${accountId},${now},3,'follow_up','Confirm the maintenance window.')`;
  await demoDraft(app, actor, revision);
  await page.goto(desk.origin + '/investigations');
  const card = page.getByRole('article', { name: 'Checkout activity' });
  const filter = page.getByLabel('Awaiting decision only');
  await filter.press('Space');
  await expect(filter).toBeChecked();
  await expect(card).toContainText('Suspicious');
  await expect(card).toContainText('Undetermined');
  await expect(card).toContainText('Redacted');
  await disclosure(card, 'Evidence (2 events, 1 alert)').press('Enter');
  await expect(card.getByRole('heading', { name: 'Case at draft time' })).toBeVisible();
  await expect(card.getByText('Open · Assigned')).toBeVisible();
  await expect(card).toContainText('1 linked event was unavailable.');
  await expect(card).toContainText('skipped notes from automation');
  await expect(card).toContainText('reported more events');
  await expect(card).toContainText('The draft cites rows 1, 2.');
  await expect(
    card.getByRole('table', { name: 'Evidence rows' }).getByText('(cited)', { exact: false })
  ).toHaveCount(2);
  await page.keyboard.press('Tab');
  await expect(disclosure(card, 'Services and actors')).toBeFocused();
  await page.keyboard.press('Space');
  await expect(card.getByText('checkout.api', { exact: true })).toBeVisible();
  await expect(card.getByText('Example operator')).toBeVisible();
  await expect(card.getByText('Release lead')).toBeVisible();
  await disclosure(card, 'Notes and timeline').press('Enter');
  await expect(card.getByText('The release team reported a delay. [redacted]')).toBeVisible();
  await expect(card.getByText('Confirm the maintenance window.')).toBeVisible();
  await expect(card.getByText(/Undetermined to Suspicious/)).toBeVisible();
  await disclosure(card, /^Alerts/).press('Enter');
  await expect(card.getByText('Activity after release.')).toBeVisible();
  await expect(card.getByText('4 events reported · 2 retained')).toBeVisible();
  await expect(card).toContainText('Version 2');
  await disclosure(card, 'Linked events').press('Space');
  await expect(card.getByText(/Actor 1 · Service 1 · Target Project 1/)).toBeVisible();
  await expect(card.getByText(/Actor 1 · GitHub · Target Project 1/)).toBeVisible();
  await expect(card.getByText('Linked directly to the case · Alert 1')).toBeVisible();
  await expect(card).not.toContainText(
    /demo-project|do-not-forward|example.invalid|Automated reminder|Private example/
  );
  await expect(card.getByRole('link')).toHaveCount(1);
  expect(await fits(page)).toBe(true);
  await button(page, 'Record verdict').press('Enter');
  await expect(page.getByText('Verdict and note recorded. The case remains open.')).toBeFocused();
  await expect(page.getByText('No drafts need a decision.')).toBeVisible();
  await page.reload();
  await expect(filter).toBeChecked();
  await button(page, 'Show all runs').press('Space');
  await expect(card).toContainText('Accepted');
  await expect(button(page, 'Record verdict')).toHaveCount(0);
  expect(await app`select status,verdict from cases where id=${id}`).toEqual([
    { status: 'open', verdict: 'undetermined' },
  ]);
  expect(
    await app`select id from case_notes where case_id=${id} and body like 'Reviewed Codex draft%'`
  ).toHaveLength(1);
  await app`update cases set severity='critical',title='Updated checkout activity' where id=${id}`;
  await page.reload();
  const updated = page.getByRole('article', { name: 'Updated checkout activity' });
  await expect(updated).toContainText('Now Critical');
  await disclosure(updated, 'Evidence (').click();
  await expect(updated.getByText('Checkout activity', { exact: true })).toBeVisible();
  await expect(updated.getByText('High', { exact: true })).toBeVisible();
});

test('a failed read and an unconfirmed decision recover without recording a second decision', async ({
  page,
  desk,
}) => {
  const { actor, revision } = await pairFixture(desk.app, desk.accountId, new Date());
  const id = await seedCase(desk.app);
  await demoDraft(desk.app, actor, revision);
  await page.route(list, (r) => r.fulfill(unavailable), { times: 1 });
  await page.goto(desk.origin + '/investigations');
  await expect(page.getByRole('heading', { name: 'Could not load investigations' })).toBeVisible();
  await expect(page.getByText('No investigations yet')).toHaveCount(0);
  await button(page, 'Retry').press('Enter');
  const card = page.getByRole('article');
  const decide = button(page, 'Dismiss draft');
  await disclosure(card, 'Evidence (').click();
  const refresh = button(page, 'Refresh');
  const read = Promise.withResolvers<void>();
  await page.route(
    list,
    async (route) => {
      await read.promise;
      await route.continue();
    },
    { times: 1 }
  );
  await refresh.press('Space');
  await expect(page.getByText(/Refreshing investigations. Last checked/)).toBeVisible();
  await expect(card.getByRole('table')).toBeVisible();
  await expect(decide).toBeDisabled();
  read.resolve();
  await expect(decide).toBeEnabled();
  await page.route(
    review,
    (r) => r.fulfill({ status: 403, json: { error: { code: 'forbidden' } } }),
    { times: 1 }
  );
  await decide.press('Space');
  await expect(card.getByRole('alert')).toContainText('not allowed');
  await expect(
    card.getByText('The decision is unconfirmed. Refresh before trying again.')
  ).toBeVisible();
  await expect(decide).toHaveCount(0);
  await page.keyboard.press('Tab');
  await expect(button(page, 'Refresh runs')).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(decide).toBeEnabled();
  const write = Promise.withResolvers<void>();
  let writes = 0;
  await page.route(review, async (route) => {
    writes++;
    await write.promise;
    // The server committed the dismissal, but the reviewer lost its response.
    await route.fetch();
    await route.abort();
  });
  await decide.press('Enter');
  await expect(decide).toHaveAttribute('aria-busy', 'true');
  await expect(decide).toBeFocused();
  await expect(button(page, 'Record verdict')).toBeDisabled();
  await expect(refresh).toBeDisabled();
  await expect(page.getByLabel('Awaiting decision only')).toBeDisabled();
  await page.keyboard.press('Enter');
  write.resolve();
  await expect(card.getByRole('alert')).toBeVisible();
  await button(page, 'Refresh runs').click();
  await expect(card).toContainText('Dismissed');
  await expect(decide).toHaveCount(0);
  await page.reload();
  await expect(card).toContainText('Dismissed');
  expect(writes).toBe(1);
  expect(await desk.app`select id from case_notes where case_id=${id}`).toHaveLength(0);
});

test('legacy and empty evidence stay readable without invented details', async ({ desk, page }) => {
  const { app, accountId } = desk;
  const { actor, revision } = await pairFixture(app, accountId, new Date());
  const id = await seedCase(app, 'Earlier draft');
  await demoDraft(app, actor, revision);
  await app`update analysis_items set proposals=proposals #- '{evidence,context}' where subject_id=${id}`;
  await emptyCase(app, 'No alerts attached');
  const assignment = assignmentSchema.parse(await call(app, actor, 'take', { revision }));
  await call(app, actor, 'finish', {
    id: assignment.id,
    brief: { ...demoBrief, evidence: [], summary: 'No linked activity.' },
  });
  await page.goto(desk.origin + '/investigations');
  const earlier = page.getByRole('article', { name: 'Earlier draft' });
  await disclosure(earlier, 'Evidence (').click();
  await expect(earlier.getByText(/Only signal groups and totals/)).toBeVisible();
  await expect(earlier.getByText('Unavailable', { exact: true })).toBeVisible();
  await expect(earlier.getByText('Services and actors')).toHaveCount(0);
  await expect(earlier.getByRole('table')).toBeVisible();
  const empty = page.getByRole('article', { name: 'No alerts attached' });
  await disclosure(empty, 'Evidence (0 events, 0 alerts)').click();
  await expect(empty.getByText('No signal groups were supplied.')).toBeVisible();
  for (const name of ['Services and actors', /^Alerts/, 'Linked events'])
    await disclosure(empty, name).click();
  for (const text of [
    'No actors included.',
    'No services included.',
    'No alerts included.',
    'No event details included.',
  ])
    await expect(empty.getByText(text)).toBeVisible();
  await expect(empty.getByRole('table')).toHaveCount(0);
  await expect(empty.getByText('Omissions')).toHaveCount(0);
  await expect(empty.getByText('No linked alerts')).toBeVisible();
  expect(await fits(page)).toBe(true);
});

test('large snapshots label all sampling limits, shortened notes and missing activity', async ({
  page,
  desk,
}) => {
  const { app, accountId } = desk;
  const { actor, revision } = await pairFixture(app, accountId, new Date());
  const id = await emptyCase(app, 'Checkout ' + 'a'.repeat(190));
  await app`insert into events(ingest_key,source,at,action,outcome,actor_kind,actor_id,target_kind,target_id)
    select 'test'||n,'otlp.team-'||n,now()-n*interval '1 minute',
    case when n=60 then 'sample_action' else 'read' end,'success','user','sample-user-'||n,'unrecognized','sample'
    from generate_series(1,60) n`;
  await app`insert into detections(key,title,severity,definition,created_by)
    values('sample-alert','Sample activity','high','{}','system')`;
  await app`insert into alerts(detection_id,case_id,at,severity,first_event_at,last_event_at,event_count,event_ids)
    select d.id,${id},e.at,'high',e.at,e.at,1,array[e.id] from detections d cross join events e where d.key='sample-alert'`;
  await app`insert into case_notes(case_id,author_id,author_kind,created_at,body)
    select ${id},${accountId},'account',now(),repeat('Reviewed by owner. ',60)||'This part is omitted.' from generate_series(1,35)`;
  const { evidence } = await demoDraft(app, actor, revision);
  const context = evidence.context;
  expect(context?.totals.events).toBe(59);
  await page.goto(desk.origin + '/investigations');
  const card = page.getByRole('article');
  await expect(card.getByText('Redacted · Limited')).toBeVisible();
  await disclosure(card, 'Evidence (59 events, 60 alerts)').click();
  await expect(card.getByText('Only the first 50 signal groups were supplied.')).toBeVisible();
  await expect(card.getByText('The desk shortened or withheld long text.')).toBeVisible();
  await expect(card.getByText('The desk left out unrecognized target types.')).toBeVisible();
  await expect(
    card.getByText('Some events used actions the desk could not include.')
  ).toBeVisible();
  await expect(card.getByText('12 of 59 services · 16 of 59 actors')).toBeVisible();
  await expect(disclosure(card, 'Notes and timeline')).toContainText(
    '30 of ' + String(context?.totals.timeline)
  );
  await expect(disclosure(card, /^Alerts/)).toContainText('12 of 60');
  await expect(disclosure(card, 'Linked events')).toContainText('48 of 59');
  await expect(card.getByRole('table').getByRole('row')).toHaveCount(51);
  await disclosure(card, 'Notes and timeline').click();
  await expect(card.getByText(/Reviewed by owner/).first()).toBeVisible();
  await expect(card).not.toContainText(/This part is omitted|sample_action/);
  expect(await fits(page)).toBe(true);
});

test('show progress and failed runs, recover from a request error, and hide draft actions once access ends', async ({
  desk,
  page,
}) => {
  const { app, accountId } = desk;
  const { actor, revision } = await pairFixture(app, accountId, new Date());
  const id = await seedCase(app, 'Interrupted run');
  await page.goto(desk.origin + '/investigations');
  await expect(page.getByText('No investigations yet')).toBeVisible();
  await expect(page.getByText(/Queued cases need/)).toBeVisible();
  await page.getByRole('link', { name: 'Open cases', exact: true }).click();
  await expect(page).toHaveURL(desk.origin + '/cases');
  await page.goBack();
  const run = assignmentSchema.parse(await call(app, actor, 'take', { revision }));
  await button(page, 'Refresh').click();
  await expect(page.getByText('Running', { exact: true })).toBeVisible();
  await expect(button(page, 'Record verdict')).toHaveCount(0);
  await call(app, actor, 'finish', { id: run.id, failure: 'interrupted' });
  await button(page, 'Refresh').click();
  const card = page.getByRole('article');
  await expect(card.getByText('Failed', { exact: true })).toBeVisible();
  await expect(card.getByText(/Interrupted. No draft was saved/)).toBeVisible();
  await card.getByRole('link').click();
  const send = button(page, 'Request investigation');
  await expect(page.getByText(/sets aside drafts awaiting review/)).toBeVisible();
  await page.route(request, (r) => r.fulfill(unavailable), { times: 1 });
  await send.press('Enter');
  await expect(page.getByRole('region', { name: 'Analysis' }).getByRole('alert')).toBeVisible();
  await send.press('Space');
  await expect(page.getByText('An investigation is already queued or running.')).toBeVisible();
  await app`update cases set status='closed',closed_at=now() where id=${id}`;
  await page.reload();
  await expect(page.getByRole('region', { name: 'Analysis' })).toBeVisible();
  await expect(send).toHaveCount(0);
  await page.goto(desk.origin + '/investigations');
  await expect(card).toBeVisible();
  await desk.owner`update sessions set expires_at=now()-interval '1 second'`;
  await button(page, 'Refresh').click();
  await expect(page.getByText(/Your session has ended/)).toBeVisible();
  await expect(card).toHaveCount(0);
});

test('return to a filtered queue, retire a superseded draft and recheck a concurrent decision', async ({
  page,
  desk,
}) => {
  const { app, accountId } = desk;
  const { actor, revision } = await pairFixture(app, accountId, new Date());
  const id = await seedCase(app, 'Recent activity');
  await demoDraft(app, actor, revision);
  await page.goto(desk.origin + '/investigations');
  const waiting = page.getByLabel('Awaiting decision only');
  await waiting.check();
  await page.getByRole('article').getByRole('link').click();
  await expect(page).toHaveURL(desk.origin + '/cases/' + id);
  const pending = Promise.withResolvers<void>();
  let requests = 0;
  await page.route(request, async (r) => {
    requests++;
    await pending.promise;
    await r.continue();
  });
  const send = button(page, 'Request investigation');
  await send.press('Enter');
  await expect(send).toHaveAttribute('aria-busy', 'true');
  await expect(send).toBeFocused();
  await page.keyboard.press('Space');
  pending.resolve();
  await expect(page.getByText('Investigation queued.')).toBeVisible();
  expect(requests).toBe(1);
  await page.goBack();
  await expect(waiting).toBeChecked();
  await expect(page.getByText('No drafts need a decision.')).toBeVisible();
  await button(page, 'Show all runs').click();
  const stale = page.getByRole('article').filter({ hasText: 'Stale' });
  await expect(stale).toBeVisible();
  await expect(stale.getByRole('button')).toHaveCount(0);
  const latest = await demoDraft(app, actor, revision);
  await button(page, 'Refresh').click();
  await expect(button(page, 'Record verdict')).toBeEnabled();
  await call(app, human(accountId), 'review', { id: latest.id, decision: 'dismissed' });
  await button(page, 'Record verdict').click();
  await expect(page.getByRole('article').getByRole('alert')).toContainText(
    'changed while you were working'
  );
  await button(page, 'Refresh runs').click();
  await expect(page.getByText('Dismissed', { exact: true })).toBeVisible();
  await expect(button(page, 'Record verdict')).toHaveCount(0);
  expect(await app`select id from case_notes where case_id=${id}`).toHaveLength(0);
});

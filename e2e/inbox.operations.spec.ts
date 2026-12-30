import type { Page } from '@playwright/test';
import { runInboxCycle } from '../apps/worker/src/inbox.js';
import { discordPayload, type Relay } from '../apps/worker/src/inbox-discord.js';
import { test, expect } from './desk.js';

function controls(page: Page) {
  const button = (name: string) => page.getByRole('button', { name, exact: true });
  const check = (name: string) => page.getByRole('checkbox', { name, exact: true });
  return {
    refresh: button('Refresh'),
    unread: check('Unread only'),
    one: page.getByRole('button', { name: /^Mark read/ }),
    batch: button('Mark page read'),
    next: button('Next page'),
    back: button('Previous page'),
    topic: page.getByRole('combobox', { name: 'Notification type' }),
    local: check('Inbox'),
    discord: check('Discord'),
    save: button('Save delivery'),
    discard: button('Discard changes'),
    send: button('Send Discord test'),
    count: (n: number) => page.getByRole('link', { name: `Inbox, ${n} unread`, exact: true }),
    cases: page.getByRole('link', { name: /A new case has opened/ }),
  };
}

async function fits(page: Page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
    true
  );
}

test('read a page, follow a record and reopen the same inbox', async ({ page, desk }) => {
  const c = controls(page);
  await page.goto(desk.origin + '/inbox');
  await expect(c.count(0)).toBeVisible();
  await expect(page.getByText('New notifications will appear here.')).toBeVisible();
  await expect(c.batch).toBeDisabled();
  await desk.app`insert into cases(title,severity,written_by_kind)
    select 'Review '||n,'medium','system' from generate_series(1,26)n`;
  await c.refresh.click();
  await expect(c.count(26)).toBeVisible();
  const onPage = page.locator('.inbox-scope');
  await expect(onPage).toHaveText('25 unread on this page');
  await expect(page.locator('tr[data-unread=true]')).toHaveCount(25);
  await expect(c.one).toHaveCount(25);
  await fits(page);
  await c.next.click();
  await expect(c.one).toHaveCount(1);
  await expect(onPage).toHaveText('1 unread on this page');
  await c.back.click();
  await expect(c.one).toHaveCount(25);
  await c.one.first().click();
  await expect(page.getByText('Marked 1 as read.')).toBeVisible();
  await expect(c.count(25)).toBeVisible();
  await expect(c.one).toHaveCount(24);
  await expect(onPage).toHaveText('24 unread on this page');
  await expect(page.locator('tr[data-unread=false]')).toHaveCount(1);
  await c.unread.check();
  await expect(c.one).toHaveCount(25);
  await c.batch.click();
  await expect(page.getByText('Marked 25 as read.')).toBeVisible();
  await expect(page.getByText('No unread notifications.')).toBeVisible();
  await expect(onPage).toHaveCount(0);
  await c.unread.uncheck();
  await expect(c.cases).toHaveCount(25);
  await c.cases.first().click();
  await expect(page).toHaveURL(/\/cases\/[a-f0-9-]{36}$/);
  await c.count(0).click();
  await expect(page).toHaveURL(desk.origin + '/inbox');
  await page.reload();
  await expect(c.cases).toHaveCount(25);
  await expect(onPage).toHaveText('0 unread on this page');
  await expect(page.locator('tr[data-unread=false]')).toHaveCount(25);
  await expect(c.batch).toBeDisabled();
  await expect(c.count(0)).toBeVisible();
  expect(
    await desk.app`select 1 from inbox_recipients where read_at is not null and account_id=${desk.accountId}`
  ).toHaveLength(26);
});

test('edit team delivery by keyboard, discard, save, reload and switch to a member', async ({
  page,
  desk,
}) => {
  const c = controls(page);
  await page.goto(desk.origin + '/inbox');
  await expect(page.getByText('Discord off')).toBeVisible();
  await expect(c.send).toBeDisabled();
  await expect(c.save).toBeDisabled();
  await c.topic.selectOption({ label: 'New cases' });
  await c.local.focus();
  await c.local.press('Space');
  await expect(c.local).not.toBeChecked();
  await expect(c.topic).toBeDisabled();
  await c.discord.check();
  await c.discard.click();
  await expect(c.local).toBeChecked();
  await expect(c.discord).not.toBeChecked();
  await c.local.uncheck();
  await c.discord.check();
  await c.save.click();
  await expect(page.getByText('Saved for new cases.')).toBeVisible();
  await desk.app`insert into cases(title,severity,written_by_kind) values('Muted','medium','system')`;
  await page.reload();
  await c.topic.selectOption('case_opened');
  await expect(c.local).not.toBeChecked();
  await expect(c.discord).toBeChecked();
  await expect(c.count(0)).toBeVisible();
  await c.local.check();
  await c.discord.uncheck();
  await c.save.click();
  await expect(page.getByText('Saved for new cases.')).toBeVisible();
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await desk.app`insert into cases(title,severity,written_by_kind) values('Member view','medium','system')`;
  await page.reload();
  await expect(page.getByText('Administrators manage team delivery.')).toBeVisible();
  await expect(c.topic).toHaveCount(0);
  await expect(c.send).toHaveCount(0);
  await expect(c.count(1)).toBeVisible();
  await c.one.click();
  await expect(c.count(0)).toBeVisible();
  await fits(page);
});

test('prevent an empty inbox configuration and recover from a concurrent edit', async ({
  page,
  desk,
}) => {
  await desk.owner`update inbox_topics set inbox=(kind='finding')`;
  const c = controls(page);
  await page.goto(desk.origin + '/inbox');
  await c.local.uncheck();
  await expect(page.getByText('Keep at least one inbox topic enabled.')).toBeVisible();
  await expect(c.save).toBeDisabled();
  await c.discard.click();
  await c.discord.check();
  await desk.owner`update inbox_topics set version=version+1 where kind='finding'`;
  await c.save.click();
  await expect(page.getByText(/This changed while you were working/)).toBeVisible();
  await page.reload();
  await expect(c.discord).not.toBeChecked();
  await c.discord.check();
  await c.save.click();
  await expect(page.getByText('Saved for high and critical findings.')).toBeVisible();
  await expect(c.save).toBeDisabled();
});

test('hold and retry a failed read, recover the badge and retry a failed acknowledgement', async ({
  page,
  desk,
}) => {
  const c = controls(page);
  const path = '**/api/v1/capabilities/notifications.';
  const waiting = Promise.withResolvers<void>();
  await page.route(path + 'list', async (route) => {
    await waiting.promise;
    await route.abort();
  });
  await page.route(path + 'count', (route) => route.abort());
  await page.route(path + 'settings_get', (route) => route.abort());
  await page.goto(desk.origin + '/inbox');
  try {
    await expect(page.getByText('Loading...', { exact: true })).toBeVisible();
    await expect(c.unread).toBeDisabled();
    await expect(page.getByRole('link', { name: 'Inbox, count unavailable' })).toBeVisible();
  } finally {
    waiting.resolve();
  }
  await expect(page.getByText(/The request failed/)).toHaveCount(2);
  await page.unroute(path + 'list');
  await page.unroute(path + 'count');
  await page.unroute(path + 'settings_get');
  await desk.app`insert into cases(title,severity,written_by_kind)
    select repeat('A',180)||n,'medium','system' from generate_series(1,101)n`;
  await c.refresh.click();
  await expect(c.count(101)).toContainText('99+');
  await expect(c.topic).toBeVisible();
  await expect(c.one).toHaveCount(25);
  await fits(page);
  await page.route(path + 'mark_read', (route) => route.abort());
  await c.one.first().click();
  await expect(page.getByText(/The request failed/)).toBeVisible();
  await expect(c.count(101)).toBeVisible();
  await page.unroute(path + 'mark_read');
  await c.one.first().click();
  await expect(c.count(100)).toBeVisible();
  await expect(page.getByText(/The request failed/)).toHaveCount(0);
});

test('check an opt-in test receipt with an in-process receiver, then show unavailable states', async ({
  page,
  desk,
}) => {
  const c = controls(page);
  const sent: string[] = [];
  const relay: Relay = {
    channel: 'ready',
    send: (notice) => {
      sent.push(discordPayload(notice, null));
      return Promise.resolve({ state: 'sent' });
    },
  };
  const now = new Date();
  await runInboxCycle(desk.app, now, relay);
  await page.goto(desk.origin + '/inbox');
  await expect(page.getByText('Discord configured')).toBeVisible();
  await c.send.click();
  await expect(page.getByText(/Last test .*Queued for Discord/)).toBeVisible();
  await c.send.click();
  await expect(page.getByText(/One test per minute/)).toBeVisible();
  await runInboxCycle(desk.app, now, relay);
  expect(sent).toEqual([
    JSON.stringify({
      content: 'Security desk notification test.',
      allowed_mentions: { parse: [] },
    }),
  ]);
  await c.refresh.click();
  await expect(page.getByText(/Last test .*Sent to Discord/)).toBeVisible();
  await runInboxCycle(desk.app, now, { channel: 'invalid' });
  await c.refresh.click();
  await expect(page.getByText('Discord needs attention')).toBeVisible();
  await expect(c.send).toBeDisabled();
  await desk.owner`update inbox_runtime set checked_at=now()-interval '6 minutes'`;
  await c.refresh.click();
  await expect(page.getByText('Worker unavailable')).toBeVisible();
  await expect(c.send).toBeDisabled();
  await fits(page);
});

test('explain delivery pauses, rejected notices and missing acknowledgements', async ({
  page,
  desk,
}) => {
  const c = controls(page);
  const now = new Date();
  if (now.getUTCHours() < 9) now.setUTCHours(9);
  const relay: Relay = {
    channel: 'ready',
    send: () => Promise.resolve({ state: 'limited', seconds: 600 }),
  };
  await runInboxCycle(desk.app, now, relay);
  await desk.owner`update inbox_topics set discord=true where kind='case_opened'`;
  await desk.app`insert into cases(title,severity,written_by_kind)
    values ('Review A','high','system'),('Review B','high','system')`;
  await runInboxCycle(desk.app, now, relay);
  await page.goto(desk.origin + '/inbox');
  await expect(page.getByText(/Delivery paused until/)).toBeVisible();
  await expect(page.getByText(/Discord retry scheduled for/)).toBeVisible();
  const later = new Date(now.getTime() + 602000);
  await runInboxCycle(desk.app, later, {
    channel: 'ready',
    send: () => Promise.resolve({ state: 'unknown' }),
  });
  await runInboxCycle(desk.app, later, {
    channel: 'ready',
    send: () => Promise.resolve({ state: 'refused' }),
  });
  await c.refresh.click();
  await expect(page.getByText('Discord delivery unconfirmed')).toBeVisible();
  await expect(page.getByText('Discord delivery failed')).toBeVisible();
  await expect(page.getByText('0 queued, 2 failed or unconfirmed in 24 hours')).toBeVisible();
  await fits(page);
});

test('the badge polls without disturbing the list and new notices open the correct queues', async ({
  page,
  desk,
}) => {
  const c = controls(page);
  await page.clock.install();
  await page.goto(desk.origin + '/inbox');
  await expect(c.count(0)).toBeVisible();
  // The header and the lazy inbox load independently. Establish the original list
  // before publishing notices so this checks polling, not the first page request.
  await expect(page.getByText('New notifications will appear here.')).toBeVisible();
  await desk.app`with a as (insert into assets(kind,key,name) values('repo','test','Sample') returning id)
    insert into findings(asset_id,source,fingerprint,rule_id,title,severity)
    select id,'scanner','first','review','Sample issue','high' from a`;
  await desk.app`insert into response_actions(source,digest,expires_at,reason,action,target_kind,target_id,proposed_by_kind)
    values('manual-staging',repeat('c',64),now()+interval '1 day','Review settings','review','sample','one','system')`;
  await desk.app`insert into jobs(kind,state) select 'summary','failed' from generate_series(1,3)`;
  await desk.app`insert into alerts(detection_id,severity,first_event_at,last_event_at,event_count)
    select id,'medium',now(),now(),2 from detections limit 1`;
  await desk.app`select inbox_publish('provider_stale',gen_random_uuid(),'provider',gen_random_uuid(),null,now())`;
  await desk.app`select inbox_publish('digest',gen_random_uuid(),'summary',null,null,now(),null,1,0,0)`;
  await desk.app`insert into edr_detections(fingerprint,rule_id,hostname,severity,title,summary,first_seen_at,last_seen_at)
    values('sample','edr:sample','ledger-api.example.com','critical','Sample detection','Sample',now(),now())`;
  await desk.app`select inbox_publish('unanswered',gen_random_uuid(),'summary',null,'critical',now(),null,3,2)`;
  await page.clock.fastForward(61_000);
  await expect(c.count(8)).toBeVisible();
  await expect(page.getByText('New notifications will appear here.')).toBeVisible();
  await c.refresh.click();
  const destinations = [
    [/Review a high or critical finding/, /\/findings\/[a-f0-9-]{36}$/],
    [/A manual response needs approval/, /\/response\/[a-f0-9-]{36}$/],
    [/Three consecutive jobs/, /\/jobs$/],
    [/New alert with 2 events/, /\/alerts$/],
    [/A provider feed/, /\/providers$/],
    [/Daily summary/, /\/reports$/],
    [/New runtime detection with 1 event/, /\/cloud-posture\/runtime$/],
    [/Nobody has picked up 3 high or critical items, including 2 open cases/, /\/cases$/],
  ] as const;
  for (const [name, url] of destinations) {
    await page.getByRole('link', { name }).click();
    await expect(page).toHaveURL(url);
    if (page.url().endsWith('/runtime'))
      await expect(page.getByText('Sample detection').first()).toBeVisible();
    await c.count(8).click();
    await expect(page).toHaveURL(desk.origin + '/inbox');
  }
  await expect(c.one).toHaveCount(8);
});

test('locks the controls during a save and an acknowledgement', async ({ page, desk }) => {
  const c = controls(page);
  await desk.app`insert into cases(title,severity,written_by_kind) values('Review','low','system')`;
  await page.goto(desk.origin + '/inbox');
  const save = Promise.withResolvers<void>();
  await page.route('**/api/v1/capabilities/notifications.settings_set', async (route) => {
    await save.promise;
    await route.continue();
  });
  try {
    await c.discord.check();
    await c.save.click();
    await expect(page.getByRole('button', { name: 'Saving...' })).toBeDisabled();
    await expect(c.local).toBeDisabled();
    await expect(c.topic).toBeDisabled();
    await expect(c.discard).toBeDisabled();
  } finally {
    save.resolve();
  }
  await expect(page.getByText('Saved for high and critical findings.')).toBeVisible();
  const mark = Promise.withResolvers<void>();
  await page.route('**/api/v1/capabilities/notifications.mark_read', async (route) => {
    await mark.promise;
    await route.continue();
  });
  try {
    await c.one.click();
    await expect(page.getByRole('button', { name: 'Marking...' })).toBeDisabled();
    await expect(c.batch).toBeDisabled();
    await expect(c.unread).toBeDisabled();
    await expect(c.refresh).toBeDisabled();
  } finally {
    mark.resolve();
  }
  await expect(page.getByText('Marked 1 as read.')).toBeVisible();
  await expect(c.count(0)).toBeVisible();
});

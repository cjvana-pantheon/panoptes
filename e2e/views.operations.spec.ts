import type { Page, Locator } from '@playwright/test';
import type { Sql } from '@panoptes/db';
import { expect, test } from './desk.js';

const sample = {
  kind: 'search',
  action: 'read',
  actorKind: 'user',
  actorId: 'sample',
  source: 'demo',
  address: '',
  window: { type: 'relative', minutes: 60 },
};
async function addView(db: Sql, owner: string, name: string, shared = false) {
  await db`insert into saved_event_views(owner_account_id,name,shared,definition)
    values(${owner},${name},${shared},${db.json(sample)})`;
}
function controls(page: Page) {
  const search = page.getByRole('region', { name: 'Search events', exact: true });
  const hunt = page.getByRole('region', { name: 'Hunt', exact: true });
  const dialog = page.getByRole('dialog');
  const button = (name: string) => page.getByRole('button', { name, exact: true });
  const open = (match: RegExp) => dialog.getByRole('button', { name: match }).click();
  const name = dialog.getByLabel('View name');
  const range = dialog.getByLabel('Time window');
  const counters = { search: 0, hunt: 0 };
  page.on('request', (req) => {
    if (req.url().endsWith('/capabilities/events.search')) counters.search++;
    if (req.url().endsWith('/capabilities/events.hunt')) counters.hunt++;
  });
  return { search, hunt, dialog, button, open, name, range, counters };
}
async function fits(page: Page, dialog: Locator) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
    true
  );
  expect(await dialog.evaluate((el) => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
}

test('save a private search, preview a rolling hour, load, edit and restore without running', async ({
  page,
  desk,
}) => {
  await desk.app`insert into events(ingest_key,source,at,actor_kind,actor_id,action,outcome)
    values('saved-test','demo',now()-interval '10 minutes','user','reviewer','read','success')`;
  const c = controls(page);
  await page.goto(desk.origin + '/events');
  await c.search.getByLabel('Actor id').fill('reviewer');
  await c.search.getByLabel('Action').selectOption('read');
  await c.button('Save search').click();
  await expect(c.range).toHaveValue('1440');
  await c.button('Save privately').click();
  await expect(c.dialog.getByRole('alert')).toContainText('Enter a name');
  await c.button('Cancel').click();
  await expect(c.dialog).not.toBeVisible();
  await c.button('Save search').click();
  await c.name.fill('Reviewer activity');
  await c.range.selectOption('60');
  await expect(c.dialog.getByText('The dates update', { exact: false })).toBeVisible();
  await fits(page, c.dialog);
  await c.button('Save privately').click();
  await expect(c.search.getByText('Saved privately.')).toBeVisible();
  expect(c.counters.search).toEqual(1);
  expect(await desk.app`select shared from saved_event_views`).toEqual([{ shared: false }]);
  await page.reload();
  await c.button('Saved searches').click();
  const baseline = c.counters.search;
  await c.open(/^Reviewer activity/);
  await expect(c.dialog.getByText('Last hour', { exact: true })).toBeVisible();
  await expect(c.dialog.getByText('Private', { exact: true })).toBeVisible();
  await fits(page, c.dialog);
  await c.button('Load filters').click();
  await expect(c.search.getByLabel('Actor id')).toHaveValue('reviewer');
  await expect(c.search.getByLabel('Action')).toHaveValue('read');
  const start = await c.search.getByLabel('From').inputValue();
  const end = await c.search.getByLabel('Until').inputValue();
  expect(
    await page.evaluate(([a, b]) => Date.parse(b) - Date.parse(a), [start, end] as const)
  ).toBe(3600000);
  await c.search.getByLabel('Source').fill('demo');
  expect(c.counters.search).toBe(baseline);
  await c.button('Search').click();
  await expect(c.button('Restore last search')).toBeDisabled();
  await expect(c.search.getByRole('table')).toContainText('reviewer');
  await expect(c.button('Search')).toBeEnabled();
  await c.search.getByLabel('Source').fill('different');
  await c.button('Restore last search').click();
  await expect(c.search.getByLabel('Source')).toHaveValue('demo');
  expect(c.counters.search).toBe(baseline + 1);
  await page.reload();
  await expect(c.button('Search')).toBeEnabled();
  await expect(c.button('Restore last search')).toHaveCount(0);
});

test('save fixed aggregation dates and reload editable groups with an independent last run', async ({
  page,
  desk,
}) => {
  const c = controls(page);
  await page.goto(desk.origin + '/events');
  await c.button('Hunt').press('Enter');
  await c.button('Exports by actor').click();
  await c.button('Apply filters').click();
  const group = c.hunt.getByRole('checkbox', { name: 'Country' });
  const bucket = c.hunt.getByLabel('Time bucket');
  await group.check();
  await bucket.selectOption('hour');
  await c.hunt.getByLabel('Most rows').fill('27');
  await c.hunt.getByLabel('From', { exact: true }).fill('2026-01-01T12:00');
  await c.hunt.getByLabel('Until', { exact: true }).fill('2026-01-09T12:00');
  await c.button('Save hunt').click();
  await c.name.fill('Export counts');
  await expect(c.range).toHaveValue('fixed');
  await expect(c.dialog.getByText('Actor id, Country')).toBeVisible();
  await expect(c.dialog.getByText('Fixed dates')).toBeVisible();
  await fits(page, c.dialog);
  await c.button('Save privately').click();
  await expect(c.hunt.getByText('Saved privately.')).toBeVisible();
  await page.reload();
  await c.button('Saved hunts').click();
  await c.open(/^Export counts/);
  await c.button('Load filters').click();
  await expect(c.hunt.getByLabel('From', { exact: true })).toHaveValue('2026-01-01T12:00');
  await expect(group).toBeChecked();
  await expect(bucket).toHaveValue('hour');
  await expect(c.hunt.getByLabel('Most rows')).toHaveValue('27');
  await bucket.selectOption('day');
  expect(c.counters.hunt).toBe(0);
  await c.button('Run hunt').click();
  await expect(c.hunt.getByTestId('hunt-query')).toContainText('export');
  await c.button('Saved hunts').click();
  await c.open(/^Export counts/);
  await c.button('Load filters').click();
  await expect(bucket).toHaveValue('hour');
  await expect(c.hunt.getByTestId('hunt-query')).toHaveCount(0);
  await c.button('Restore last hunt').click();
  await expect(bucket).toHaveValue('day');
  expect(c.counters.hunt).toBe(1);
});

test('browse and find views, rename with collision recovery, and confirm deletion', async ({
  page,
  desk,
}) => {
  const c = controls(page);
  await page.goto(desk.origin + '/events');
  await c.button('Saved searches').click();
  await expect(c.dialog.getByText(/No saved searches yet/)).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(c.button('Saved searches')).toBeFocused();
  for (let n = 1; n <= 8; n++) await addView(desk.app, desk.accountId, 'Review ' + n);
  await c.button('Saved searches').click();
  await expect(c.dialog.getByRole('listitem')).toHaveCount(6);
  await c.button('Next page').click();
  await expect(c.dialog.getByRole('listitem')).toHaveCount(2);
  await c.button('Previous page').click();
  await expect(c.dialog.getByRole('listitem')).toHaveCount(6);
  const search = c.dialog.getByLabel('Filter by name');
  await search.fill('missing');
  await c.button('Find').click();
  await expect(c.dialog.getByText('No saved views match this name.')).toBeVisible();
  await c.button('Reset').click();
  await expect(c.dialog.getByRole('listitem')).toHaveCount(6);
  await search.fill('review 1');
  await search.press('Enter');
  await c.open(/^Review 1/);
  await c.button('Back to list').click();
  await expect(search).toHaveValue('review 1');
  await c.open(/^Review 1/);
  await c.button('Rename').click();
  await c.name.fill('Review 3');
  await c.button('Save name').click();
  await expect(c.dialog.getByRole('alert')).toContainText('That name is taken');
  await c.button('Cancel').click();
  await c.button('Rename').click();
  await c.name.fill('Latest review');
  await c.button('Save name').click();
  await expect(c.dialog.getByText('View renamed.')).toBeVisible();
  await c.button('Delete').click();
  await c.button('Cancel').click();
  await c.button('Close').click();
  await page.reload();
  await c.button('Saved searches').click();
  await c.open(/^Latest review/);
  await c.button('Delete').click();
  await c.button('Delete permanently').click();
  await expect(c.search.getByText('View deleted.')).toBeVisible();
  expect(await desk.app`select id from saved_event_views where name='Latest review'`).toHaveLength(
    0
  );
});

test('owners deliberately share and revoke, readers reload authorization before applying', async ({
  page,
  desk,
}) => {
  await addView(desk.app, desk.accountId, 'My filters');
  const c = controls(page);
  await page.goto(desk.origin + '/events');
  await c.button('Saved searches').click();
  await c.open(/^My filters/);
  await c.button('Share with team').click();
  await expect(c.dialog.getByText(/including any actor IDs/)).toBeVisible();
  await c.button('Cancel').click();
  expect(await desk.app`select shared from saved_event_views`).toEqual([{ shared: false }]);
  await c.button('Share with team').click();
  await c.button('Share read-only').click();
  await expect(c.dialog.getByText('Team access granted.')).toBeVisible();
  expect(await desk.app`select shared from saved_event_views`).toEqual([{ shared: true }]);
  await c.button('Remove team access').click();
  await c.button('Make private').click();
  await expect(c.dialog.getByText('Team access removed.')).toBeVisible();
  await c.button('Close').click();
  const [other] = await desk.app<{ id: string }[]>`insert into accounts(role,email,display_name)
    values('admin','other@example.test','Other operator') returning id`;
  if (!other) throw new Error('Expected a test operator.');
  await addView(desk.app, other.id, 'Team sample', true);
  await addView(desk.app, other.id, 'Hidden sample');
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.reload();
  await c.button('Saved searches').click();
  await expect(c.dialog.getByRole('listitem')).toHaveCount(2);
  await expect(c.dialog.getByText('Hidden sample')).toHaveCount(0);
  await c.open(/^Team sample/);
  await expect(c.dialog.getByText(/Shared read-only/)).toBeVisible();
  await expect(c.button('Rename')).toHaveCount(0);
  await expect(c.button('Delete')).toHaveCount(0);
  await expect(c.button('Share with team')).toHaveCount(0);
  const before = c.counters.search;
  await c.button('Load filters').click();
  await expect(c.search.getByLabel('Actor id')).toHaveValue('sample');
  await c.button('Save search').click();
  await c.name.fill('Member copy');
  await c.button('Save privately').click();
  await expect(c.search.getByText('Saved privately.')).toBeVisible();
  await c.button('Saved searches').click();
  await c.open(/^Member copy/);
  await expect(c.button('Rename')).toBeVisible();
  await expect(c.button('Share with team')).toHaveCount(0);
  await c.button('Back to list').click();
  await c.open(/^Team sample/);
  await expect(c.button('Load filters')).toBeEnabled();
  await desk.app`update saved_event_views set shared=false,revision=revision+1 where owner_account_id=${other.id}`;
  await c.button('Load filters').click();
  await expect(c.dialog.getByRole('alert')).toContainText('no longer available');
  await expect(c.dialog.getByText('Team sample')).toHaveCount(0);
  await c.button('Refresh list').click();
  await expect(c.dialog.getByRole('listitem')).toHaveCount(2);
  await c.button('Close').click();
  expect(c.counters.search).toBe(before);
});

test('retry reads and saves, correct dates and reopen a concurrently updated view', async ({
  page,
  desk,
}) => {
  const c = controls(page);
  await page.goto(desk.origin + '/events');
  const path = '**/api/v1/capabilities/views.';
  const release = Promise.withResolvers<void>();
  await page.route(path + 'list', async (route) => {
    await release.promise;
    await route.abort();
  });
  try {
    await c.button('Saved searches').click();
    await expect(c.dialog.getByText('Loading saved views...')).toBeVisible();
    await expect(c.button('Find')).toBeDisabled();
  } finally {
    release.resolve();
  }
  await expect(c.dialog.getByRole('alert')).toContainText('The request failed');
  await page.unroute(path + 'list');
  await c.button('Refresh list').click();
  await expect(c.dialog.getByText(/No saved searches yet/)).toBeVisible();
  await c.button('Close').click();
  await c.button('Save search').click();
  await c.name.fill('Recoverable');
  await c.range.selectOption('fixed');
  await expect(c.dialog.getByRole('alert')).toContainText('Set both dates');
  await expect(c.button('Save privately')).toBeDisabled();
  await c.range.selectOption('10080');
  await page.route(path + 'save', (route) => route.abort());
  await c.button('Save privately').click();
  await expect(c.dialog.getByRole('alert')).toContainText('The request failed');
  await expect(c.name).toHaveValue('Recoverable');
  await page.unroute(path + 'save');
  await c.button('Save privately').click();
  await expect(c.search.getByText('Saved privately.')).toBeVisible();
  await c.button('Saved searches').click();
  await c.open(/^Recoverable/);
  await expect(c.button('Load filters')).toBeEnabled();
  await desk.app`update saved_event_views set revision=revision+1,name='Updated'`;
  await c.button('Load filters').click();
  await expect(c.dialog.getByRole('alert')).toContainText('The view changed.');
  await c.button('Refresh list').click();
  await c.open(/^Updated/);
  await c.button('Load filters').click();
  await expect(c.search.getByText(/Filters loaded/)).toBeVisible();
  expect(c.counters.search).toBe(1);
});

import type { Page, Route } from '@playwright/test';
import type { Sql } from '@panoptes/db';
import { expect, test } from './desk.js';

const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true });
const heading = (page: Page, name: string) =>
  page.getByRole('heading', { level: 1, name, exact: true });
const rows = (page: Page) => page.locator('.rundown-row');
const docked = (page: Page) => (page.viewportSize()?.width ?? 0) >= 1280;
const fits = async (page: Page) =>
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
  ).toBeLessThanOrEqual(1);
/** Open findings in a known rank order: the first title was seen first. */
async function findings(db: Sql, severity: string, titles: string[]): Promise<void> {
  const [asset] = await db<{ id: string }[]>`
    insert into assets(key,kind,name)
    values('repo:northwind/ledger-api','repo','northwind/ledger-api')
    on conflict (key) do update set name=excluded.name returning id`;
  if (!asset) throw new Error('The repository was not created');
  for (const [at, title] of titles.entries())
    await db`insert into findings(asset_id,fingerprint,source,rule_id,severity,title,status,
        first_seen_at,last_seen_at)
      values(${asset.id},${'rundown:' + title},'scanner','opengrep:sql-concat',${severity},${title},
        'open',now()-interval '1 day'+make_interval(mins => ${at}),now())`;
}
/** How many review notes each finding holds. One decision leaves one note. */
const notes = (db: Sql) => db<{ title: string; status: string; notes: number }[]>`
  select f.title,f.status,count(c.id)::int as notes from findings f
  left join finding_comments c on c.finding_id=f.id group by f.id order by f.first_seen_at`;
const selectAll = (page: Page) =>
  page.getByRole('checkbox', { name: 'Select all visible findings for bulk review' }).check();
/** Selects every listed finding and starts one status review. */
async function review(page: Page, action: string, reason: string, count = 4): Promise<void> {
  await selectAll(page);
  await page.getByLabel('Action', { exact: true }).selectOption({ label: action });
  await page.getByLabel('Review reason (required)').fill(reason);
  await button(page, `Apply to ${count}`).click();
}

test('rank open work, move by keyboard, read the details and take an unassigned item', async ({
  page,
  desk,
}) => {
  const [detection] = await desk.app<
    { id: string }[]
  >`select id from detections order by key limit 1`;
  if (!detection) throw new Error('No detection to raise an alert from');
  await desk.app`insert into cases(title,severity,written_by_kind) values
    ('Storefront export spike','critical','system'),
    ('Review an access change','high','system'),
    ('Old preview site','low','system')`;
  await desk.app`insert into cases(title,severity,status,written_by_kind)
    values('Closed last week','critical','closed','system')`;
  await desk.app`insert into alerts(detection_id,severity,first_event_at,last_event_at,event_count)
    values(${detection.id},'medium',now(),now(),3)`;
  await page.goto(desk.origin);
  await expect(heading(page, 'Rundown')).toBeVisible();
  await expect(rows(page)).toHaveCount(4);
  await expect(page.getByText('Closed last week')).toHaveCount(0);
  const first = rows(page).nth(0);
  const second = rows(page).nth(1);
  await expect(first).toContainText('Storefront export spike');
  await expect(first).toContainText('Next');
  await expect(first).toContainText('Critical severity');
  await expect(first).toHaveAttribute('aria-selected', 'true');
  await expect(second).toContainText('New alert awaiting triage');
  await expect(rows(page).nth(2)).toContainText('Review an access change');
  await expect(rows(page).nth(3)).toContainText('Old preview site');
  for (const [segment, count] of [
    ['Act now', '2'],
    ['This week', '1'],
    ['Watching', '1'],
  ] as const)
    await expect(page.getByRole('rowheader', { name: segment + ' ' + count })).toBeVisible();
  const totals = page.getByLabel('Rundown totals');
  await expect(totals).toContainText('Open4');
  await expect(totals).toContainText('Act now2');
  await expect(totals).toContainText('UTC');
  await fits(page);
  if ((page.viewportSize()?.width ?? 0) < 480) {
    // On a phone the state chips follow the title and the actions close the header.
    const chips = await page.getByLabel('State').boundingBox();
    const actions = await button(page, 'Refresh').boundingBox();
    if (!chips || !actions) throw new Error('The page header is incomplete');
    expect(chips.y + chips.height).toBeLessThanOrEqual(actions.y);
  }

  await first.focus();
  await page.keyboard.press('ArrowDown');
  await expect(second).toBeFocused();
  await expect(second).toHaveAttribute('aria-selected', 'true');
  // An alert has no owner, so the header offers its record and no assignment.
  await expect(button(page, 'Assign to me')).toHaveCount(0);
  await expect(page.getByRole('link', { name: 'Open alerts' }).first()).toBeVisible();
  await page.keyboard.press('ArrowUp');
  await expect(first).toBeFocused();
  await page.keyboard.press('Enter');
  if (docked(page)) {
    const details = page.getByRole('complementary', { name: 'Issue 1 details' });
    await expect(details.getByRole('heading', { name: 'Storefront export spike' })).toBeFocused();
    await expect(details).toContainText('Why it is here');
    await expect(details.getByRole('link', { name: 'Open case' })).toBeVisible();
    await page.keyboard.press('Escape');
  } else {
    const sheet = page.getByRole('dialog', { name: 'Issue details' });
    await expect(sheet).toBeVisible();
    await expect(sheet).toContainText('Why it is here');
    await expect(sheet.getByRole('link', { name: 'Open case' })).toBeVisible();
    await fits(page);
    await page.keyboard.press('Escape');
    await expect(sheet).toBeHidden();
    await first.click();
    await button(page, 'Close details').click();
    await expect(sheet).toBeHidden();
  }
  await expect(first).toBeFocused();

  await page.getByRole('main').getByRole('button', { name: 'Assign to me', exact: true }).click();
  await expect(page.getByRole('status').filter({ hasText: 'Assigned to you.' })).toBeVisible();
  await expect(first.locator('.c-owner')).toHaveText('You');
  await expect(button(page, 'Assign to me')).toHaveCount(0);
  await expect(page.getByLabel('State').getByText('2 unassigned')).toBeVisible();
  const [owned] = await desk.app<{ assignee_account_id: string | null }[]>`
    select assignee_account_id from cases where title='Storefront export spike'`;
  expect(owned?.assignee_account_id).toBe(desk.accountId);
  // The pressed control left with the owner change. The keyboard stays on the item.
  await expect(first).toBeFocused();
  // Leaving for a record and coming back keeps the row that was selected.
  const third = rows(page).nth(2);
  await page.keyboard.press('ArrowDown');
  await page.keyboard.press('ArrowDown');
  await expect(third).toHaveAttribute('aria-selected', 'true');
  // The third item has no owner, so the header offers the assignment. Its record link is in
  // the details: beside the list when docked, in the sheet otherwise.
  if (docked(page))
    await page
      .getByRole('complementary', { name: 'Issue 3 details' })
      .getByRole('link', { name: 'Open case' })
      .click();
  else {
    await page.keyboard.press('Enter');
    await page
      .getByRole('dialog', { name: 'Issue details' })
      .getByRole('link', { name: 'Open case' })
      .click();
  }
  await expect(page).toHaveURL(/\/cases\/[0-9a-f-]{36}$/);
  await page.goBack();
  await expect(heading(page, 'Rundown')).toBeVisible();
  await expect(rows(page)).toHaveCount(4);
  await expect(third).toHaveAttribute('aria-selected', 'true');
  await expect(first).toHaveAttribute('aria-selected', 'false');
  // Assigning from the row, or from the sheet on a narrow screen, says so beside the item
  // and leaves the keyboard on it.
  if (docked(page)) {
    await third.getByRole('button', { name: /^Assign to me: / }).click();
    const details = page.getByRole('complementary', { name: 'Issue 3 details' });
    await expect(details.getByRole('status')).toHaveText('Assigned to you.');
    await expect(third).toBeFocused();
    // The answer belongs to the item it was taken on, not to the next one selected.
    await page.keyboard.press('ArrowUp');
    await expect(page.getByRole('complementary', { name: 'Issue 2 details' })).toBeVisible();
    await expect(page.getByRole('status').filter({ hasText: 'Assigned to you.' })).toHaveCount(0);
  } else {
    await third.click();
    const sheet = page.getByRole('dialog', { name: 'Issue details' });
    await sheet.getByRole('button', { name: 'Assign to me', exact: true }).click();
    await expect(sheet.getByRole('status')).toHaveText('Assigned to you.');
    await expect(sheet.getByRole('heading', { name: 'Review an access change' })).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(third).toBeFocused();
  }
  await expect(third.locator('.c-owner')).toHaveText('You');
});

test('recover from a failed read, explain an empty rundown and lead to the first import', async ({
  page,
  desk,
}) => {
  await page.route(
    '**/capabilities/rundown.list',
    (route) => route.fulfill({ status: 503, json: { error: { code: 'internal' } } }),
    { times: 1 }
  );
  await page.goto(desk.origin);
  await expect(heading(page, 'Rundown')).toBeVisible();
  await expect(page.getByRole('alert')).toContainText('The request failed');
  await expect(rows(page)).toHaveCount(0);
  await button(page, 'Retry').click();
  const empty = page.getByRole('heading', { name: 'No open work' });
  await expect(empty).toBeVisible();
  // An empty-state headline is a display line, like the page title.
  await expect(empty).toHaveCSS('font-family', /Bricolage Grotesque/);
  await expect(empty).toHaveCSS('font-size', '28px');
  await expect(page.getByRole('main')).toBeFocused();
  await expect(page.getByRole('alert')).toHaveCount(0);
  await expect(page.getByLabel('Rundown totals')).toContainText('Open0');
  await fits(page);
  await page.getByRole('link', { name: 'Import report', exact: true }).click();
  await expect(heading(page, 'CI reports')).toBeVisible();
  await expect(page).toHaveURL(desk.origin + '/intake');
});

test('stop a stale assignment, then page through a long rundown in rank order', async ({
  page,
  desk,
}) => {
  const [other] = await desk.owner<{ id: string }[]>`
    insert into accounts(display_name,email,role)
    values('Mira Okafor','mira@example.test','member') returning id`;
  if (!other) throw new Error('The second account was not created');
  await desk.app`insert into cases(title,severity,written_by_kind)
    values('Unowned at first','high','system')`;
  await desk.app`insert into cases(title,severity,written_by_kind)
    select 'Queue item '||lpad(n::text,2,'0'),'low','system' from generate_series(1,54) n`;
  await page.goto(desk.origin);
  await expect(rows(page)).toHaveCount(50);
  // Nothing is in Act now here: that segment is not drawn, and the next mark leads This week.
  await expect(page.getByRole('rowheader', { name: /^Act now/ })).toHaveCount(0);
  await expect(page.getByRole('rowheader', { name: 'This week 1' })).toBeVisible();
  await expect(rows(page).nth(0)).toContainText('Next');
  const more = page.getByText('50 of 55 shown. 5 more in rank order.');
  await expect(more).toBeVisible();
  // Someone else takes the first item after this page read it.
  await desk.owner`update cases set assignee_account_id=${other.id} where title='Unowned at first'`;
  await page.getByRole('main').getByRole('button', { name: 'Assign to me', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText('The owner changed');
  if (docked(page)) {
    // Beside a long list the answer must not sit above the fold of a scrolled page.
    await rows(page).nth(49).scrollIntoViewIfNeeded();
    await expect(page.getByRole('alert')).toBeInViewport();
  }
  const [kept] = await desk.app<{ assignee_account_id: string | null }[]>`
    select assignee_account_id from cases where title='Unowned at first'`;
  expect(kept?.assignee_account_id).toBe(other.id);
  await button(page, 'Refresh owner').click();
  await expect(rows(page).nth(0).locator('.c-owner')).toHaveText('Mira Okafor');
  await expect(rows(page).nth(0)).toBeFocused();
  await expect(page.getByRole('alert')).toHaveCount(0);
  await button(page, 'Show more').click();
  await expect(rows(page)).toHaveCount(55);
  await expect(rows(page).nth(50)).toBeFocused();
  await expect(rows(page).nth(50)).toHaveAttribute('aria-selected', 'true');
  await expect(button(page, 'Show more')).toHaveCount(0);
  await expect(more).toHaveCount(0);
  await expect(rows(page).nth(54).locator('.c-rank')).toHaveText('55');
  await fits(page);
});

test('report a bulk review that stopped part way and retry only what was not saved', async ({
  page,
  desk,
}) => {
  test.skip((page.viewportSize()?.width ?? 0) < 640, 'Stacked rows have no bulk selection');
  await findings(desk.app, 'high', ['Route one', 'Route two', 'Route three', 'Route four']);
  await page.goto(desk.origin);
  await expect(rows(page)).toHaveCount(4);
  let calls = 0;
  await page.route('**/capabilities/findings.triage', (route) => {
    calls += 1;
    return calls === 3 ? route.abort() : route.continue();
  });
  await review(page, 'Mark fixed', 'Verified the parameterized query');
  const problem = page.getByRole('alert');
  await expect(problem).toContainText('Updated 2 of 4 findings. 2 were not saved');
  await expect(problem).toContainText('The request failed');
  // The list was read again: the saved findings left it and the other two wait for another try.
  await expect(rows(page)).toHaveCount(2);
  await expect(rows(page).nth(0)).toContainText('Route three');
  await expect(rows(page).nth(1)).toContainText('Route four');
  await expect(page.getByLabel('Action', { exact: true })).toHaveValue('fixed');
  await expect(page.getByLabel('Review reason (required)')).toHaveValue(
    'Verified the parameterized query'
  );
  await fits(page);
  expect(calls).toBe(3);
  await button(page, 'Apply to 2').click();
  await expect(page.getByRole('status').filter({ hasText: 'Updated 2 findings.' })).toBeVisible();
  await expect(problem).toHaveCount(0);
  await expect(rows(page)).toHaveCount(0);
  expect(calls).toBe(5);
  expect(await notes(desk.app)).toEqual(
    ['Route one', 'Route two', 'Route three', 'Route four'].map((title) => ({
      title,
      status: 'fixed',
      notes: 1,
    }))
  );
});

test('never save a bulk decision twice when the reply to it is lost', async ({ page, desk }) => {
  test.skip((page.viewportSize()?.width ?? 0) < 640, 'Stacked rows have no bulk selection');
  await findings(desk.app, 'high', ['Route one', 'Route two', 'Route three', 'Route four']);
  await page.goto(desk.origin);
  await expect(rows(page)).toHaveCount(4);
  // The server saves the third change of each batch, but its reply never arrives.
  let calls = 0;
  const loseThirdReply = async (route: Route) => {
    calls += 1;
    if (calls % 4 !== 3) return route.continue();
    await route.fetch();
    return route.abort();
  };
  await page.route('**/capabilities/findings.assign', loseThirdReply);
  await selectAll(page);
  await button(page, 'Apply to 4').click();
  await expect(page.getByRole('status').filter({ hasText: 'Updated 4 findings.' })).toBeVisible();
  await expect(page.locator('.c-owner').getByText('You', { exact: true })).toHaveCount(4);
  expect(calls).toBe(4);

  calls = 0;
  await page.route('**/capabilities/findings.triage', loseThirdReply);
  // A triaged finding stays in the list, so only its record can say that the decision landed.
  await review(page, 'Mark triaged', 'Confirmed by the ledger team');
  await expect(page.getByRole('status').filter({ hasText: 'Updated 4 findings.' })).toBeVisible();
  await expect(page.getByRole('alert')).toHaveCount(0);
  await expect(rows(page)).toHaveCount(4);
  expect(calls).toBe(4);
  expect((await notes(desk.app)).map((row) => [row.status, row.notes])).toEqual(
    Array(4).fill(['triaged', 1])
  );

  // The connection goes down with the third reply: neither the record nor the list can be read.
  await page.route('**/capabilities/findings.get', (route) => route.abort(), { times: 1 });
  await page.route('**/capabilities/rundown.list', (route) => route.abort(), { times: 1 });
  await review(page, 'Mark fixed', 'Verified the parameterized query');
  const problem = page.getByRole('alert').filter({ hasText: 'Updated 2 of 4 findings.' });
  await expect(problem).toContainText('1 could not be confirmed and 1 was not saved');
  await button(page, 'Retry').click();
  // The third decision had landed, so only the fourth finding is left to apply.
  await expect(rows(page)).toHaveCount(1);
  await expect(rows(page).nth(0)).toContainText('Route four');
  await expect(problem).toBeVisible();
  await button(page, 'Apply to 1').click();
  await expect(page.getByRole('status').filter({ hasText: 'Updated 1 finding.' })).toBeVisible();
  expect((await notes(desk.app)).map((row) => [row.status, row.notes])).toEqual(
    Array(4).fill(['fixed', 2])
  );
});

test('read a decision again before the next try when nobody could say whether it was saved', async ({
  page,
  desk,
}) => {
  test.skip((page.viewportSize()?.width ?? 0) < 640, 'Stacked rows have no bulk selection');
  await findings(desk.app, 'high', ['Route one', 'Route two', 'Route three', 'Route four']);
  // The same decision was made on the last finding a week ago. It says nothing about this review.
  await desk.app`insert into finding_comments(finding_id,author_kind,author_id,body,created_at)
    select id,'account',${desk.accountId}::uuid,'triaged - Confirmed by the ledger team',
      now()-interval '7 days' from findings where title='Route four'`;
  await desk.app`update findings set status='triaged' where title='Route four'`;
  await page.goto(desk.origin);
  await expect(rows(page)).toHaveCount(4);
  let calls = 0;
  await page.route('**/capabilities/findings.triage', async (route) => {
    calls += 1;
    // The third save lands without its reply. The fourth never reaches the server.
    if (calls === 3) await route.fetch();
    return calls === 3 || calls === 4 ? route.abort() : route.continue();
  });
  await page.route('**/capabilities/findings.get', (route) => route.abort(), { times: 1 });
  await review(page, 'Mark triaged', 'Confirmed by the ledger team');
  const problem = page.getByRole('alert');
  await expect(problem).toContainText(
    'Updated 2 of 4 findings. 1 could not be confirmed and 1 was not saved.'
  );
  // Triaged findings stay in the list, so the one in doubt is still there and still selected.
  await expect(rows(page)).toHaveCount(4);
  await button(page, 'Apply to 2').click();
  await expect(problem).toContainText('Updated 1 of 2 findings. 1 was not saved');
  expect(calls).toBe(4);
  await button(page, 'Apply to 1').click();
  await expect(page.getByRole('status').filter({ hasText: 'Updated 1 finding.' })).toBeVisible();
  expect(calls).toBe(5);
  expect((await notes(desk.app)).map((row) => [row.title, row.status, row.notes])).toEqual([
    ['Route one', 'triaged', 1],
    ['Route two', 'triaged', 1],
    ['Route three', 'triaged', 1],
    ['Route four', 'triaged', 2],
  ]);
});

test('keep unsaved findings from a later page selected after a review stops', async ({
  page,
  desk,
}) => {
  test.skip((page.viewportSize()?.width ?? 0) < 640, 'Stacked rows have no bulk selection');
  await findings(
    desk.app,
    'high',
    Array.from({ length: 55 }, (_, at) => `Route ${at + 1}`)
  );
  await page.goto(desk.origin);
  await expect(rows(page)).toHaveCount(50);
  await button(page, 'Show more').click();
  await expect(rows(page)).toHaveCount(55);
  let calls = 0;
  await page.route('**/capabilities/findings.triage', (route) => {
    calls += 1;
    return calls === 3 ? route.abort() : route.continue();
  });
  await review(page, 'Mark fixed', 'Verified the parameterized query', 55);
  await expect(page.getByRole('alert')).toContainText(
    'Updated 2 of 55 findings. 53 were not saved and stay selected.'
  );
  // The list starts again at its first page. Three of the unsaved findings are on the next one.
  await expect(rows(page)).toHaveCount(50);
  const waiting = page.getByRole('status').filter({ hasText: 'not loaded' });
  await expect(waiting).toHaveText(
    '3 more selected findings are not loaded. Choose Show more to see them.'
  );
  await fits(page);
  await button(page, 'Apply to 50').click();
  await expect(page.getByRole('status').filter({ hasText: 'Updated 50 findings.' })).toBeVisible();
  // They come into view with the reason kept, so nothing is left behind unnoticed.
  await expect(rows(page)).toHaveCount(3);
  await expect(waiting).toHaveCount(0);
  await expect(page.getByLabel('Review reason (required)')).toHaveValue(
    'Verified the parameterized query'
  );
  await button(page, 'Apply to 3').click();
  await expect(rows(page)).toHaveCount(0);
  expect(calls).toBe(56);
  const saved = await notes(desk.app);
  expect(saved).toHaveLength(55);
  expect(saved.filter((row) => row.status !== 'fixed' || row.notes !== 1)).toEqual([]);
});

test('keep the deadline text clear of the severity badge when the two clocks differ', async ({
  page,
  desk,
}) => {
  // Under the default policies both severities have a queue deadline and an SLA that differ.
  await findings(desk.app, 'critical', ['Critical route']);
  await findings(desk.app, 'high', ['High route']);
  await page.goto(desk.origin);
  await expect(rows(page)).toHaveCount(2);
  await expect(rows(page).nth(0).locator('.c-due')).toContainText('SLA 72h');
  await expect(rows(page).nth(1).locator('.c-due')).toContainText('SLA 336h');
  const overlaps = await rows(page).evaluateAll((list) =>
    list.flatMap((row) => {
      const badge = row.querySelector('.severity')?.getBoundingClientRect();
      const due = row.querySelector('.c-due');
      if (!badge || !due) return ['The row is incomplete'];
      // Measure the drawn text. The cell box stays in its column while the text runs past it.
      return Array.from(due.querySelectorAll('span, time')).flatMap((line) => {
        const range = document.createRange();
        range.selectNodeContents(line);
        const text = range.getBoundingClientRect();
        const apart =
          text.right <= badge.left ||
          text.left >= badge.right ||
          text.bottom <= badge.top ||
          text.top >= badge.bottom;
        return apart
          ? []
          : [line.textContent + ' by ' + (text.right - badge.left).toFixed(1) + ' px'];
      });
    })
  );
  expect(overlaps).toEqual([]);
  await fits(page);
});

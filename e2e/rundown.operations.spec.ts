import type { Page } from '@playwright/test';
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
  await expect(second).toContainText('New alert, not triaged');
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

import type { Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import type { Sql } from '@panoptes/db';
import { expect, test } from './desk.js';

async function sample(db: Sql) {
  await db`insert into events(ingest_key,at,source,actor_kind,actor_id,action,outcome)
 select 'demo'||i,'2026-01-15T12:00:00Z'::timestamptz + interval '1 minute'*i,
 'storefront','user','Sample actor','read',(array['success','failure','denied'])[1+i%3] from generate_series(0,89) x(i)`;
}
function controls(page: Page) {
  const area = page.getByRole('region', { name: 'Search events' });
  const volume = area.getByRole('region', { name: 'Event volume' });
  const button = (name: string) => page.getByRole('button', { name, exact: true });
  const slider = volume.getByRole('slider', { name: 'Event interval' });
  const records = area.getByRole('table', { name: 'Events', exact: true }).getByRole('row');
  const field = (label: string) => area.getByLabel(label, { exact: true });
  const total = volume.locator('.volume-totals > strong');
  return { area, volume, button, slider, records, field, total };
}
async function fits(page: Page) {
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
  ).toBeLessThanOrEqual(1);
}

test('inspect the full window, narrow it and restore using only the keyboard', async ({
  page,
  desk,
}) => {
  await sample(desk.app);
  const { area, button, field, total, volume, slider, records } = controls(page);
  await page.goto(desk.origin + '/events');
  await expect(total).toHaveText('90');
  await expect(records).toHaveCount(26);
  await expect(slider).toHaveAttribute('aria-valuemax', '18');
  await expect(slider).toHaveAttribute('aria-valuenow', '18');
  await expect(volume).toContainText('Busiest interval');
  await slider.press('Home');
  await expect(volume).toContainText('Selected interval');
  await expect(slider).toHaveAttribute('aria-valuetext', /2 successful, 2 failed, 1 denied/);
  await slider.press('ArrowRight');
  await expect(slider).toHaveAttribute('aria-valuenow', '2');
  await slider.press('ArrowLeft');
  await expect(slider).toHaveAttribute('aria-valuenow', '1');
  await slider.press('End');
  await expect(slider).toHaveAttribute('aria-valuenow', '18');
  await slider.press('ArrowUp');
  await expect(slider).toHaveAttribute('aria-valuenow', '18');
  await slider.press('ArrowDown');
  await expect(slider).toHaveAttribute('aria-valuenow', '17');
  await slider.press('Escape');
  await expect(volume).toContainText('Busiest interval');
  const detail = volume.getByText('View interval totals');
  await detail.press('Space');
  const rows = volume.getByRole('table').locator('tbody tr');
  await expect(rows).toHaveCount(18);
  for (const k of [1, 2, 3]) {
    const numbers = await rows
      .locator('td:nth-of-type(' + k + ')')
      .evaluateAll((cells) => cells.map((cell) => cell.lastChild?.textContent ?? ''));
    expect(numbers.reduce((n, s) => n + Number(s), 0)).toBe(30);
  }
  await fits(page);
  const report = await new AxeBuilder({ page }).include('.event-page').analyze();
  expect(report.violations.map((x) => x.id)).toEqual([]);
  await detail.press('Enter');
  await button('Next page').click();
  await expect(button('Previous page')).toBeEnabled();
  await expect(total).toHaveText('90');
  await slider.press('Home');
  await button('Filter interval').press('Enter');
  await expect(total).toHaveText('5');
  await expect(area).toBeFocused();
  await expect(records).toHaveCount(6);
  await expect(button('Next page')).toHaveCount(0);
  await expect(field('From')).not.toHaveValue('');
  await expect(field('Until')).not.toHaveValue('');
  await expect(button('Restore previous dates')).toBeEnabled();
  await field('Source').fill('storefront');
  await expect(button('Restore previous dates')).toBeDisabled();
  await expect(button('Filter interval')).toBeDisabled();
  await field('Source').fill('');
  await button('Restore previous dates').press('Enter');
  await expect(area).toBeFocused();
  await expect(total).toHaveText('90');
  await expect(field('From')).toHaveValue('');
  await expect(field('Until')).toHaveValue('');
  await expect(records).toHaveCount(26);
  await expect(button('Restore previous dates')).toHaveCount(0);
  await fits(page);
});

test('choose empty and occupied intervals, correct dates and keep a draft across views', async ({
  desk,
  page,
}) => {
  const { field, button, total, volume, slider, area } = controls(page);
  await desk.app`insert into events(ingest_key,at,source,actor_kind,action,outcome)
 values ('first','2026-04-16 12:00Z','example','system','read','failure'),('second','2026-04-16 12:03Z','example','system','read','denied')`;
  await page.goto(desk.origin + '/events');
  await expect(total).toHaveText('2');
  await expect(slider).toHaveAttribute('aria-valuemax', '4');
  const box = await slider.boundingBox();
  if (!box) throw new Error('Missing intervals');
  await slider.click({ position: { x: box.width * 0.36, y: 38 } });
  await expect(slider).toHaveAttribute('aria-valuenow', '2');
  await expect(volume).toContainText('0 events');
  await button('Filter interval').click();
  await expect(area).toContainText('No event matches this search.');
  await expect(area).toBeFocused();
  await expect(slider).toHaveCount(0);
  await button('Restore previous dates').click();
  await expect(total).toHaveText('2');
  await slider.click({ position: { x: 4, y: 16 } });
  await expect(slider).toHaveAttribute('aria-valuetext', /0 successful, 1 failed, 0 denied/);
  await button('Filter interval').click();
  await expect(total).toHaveText('1');
  await expect(button('Filter interval')).toBeDisabled();
  await button('Clear').click();
  await field('Source').fill('example');
  await field('From').fill('2026-01-01T05:40');
  await field('Until').fill('2026-01-01T05:40');
  await expect(area.getByRole('alert')).toContainText('end after the start');
  await expect(button('Search')).toBeDisabled();
  await button('Hunt').click();
  await expect(area).toBeHidden();
  await button('Event log').press('Enter');
  await expect(field('Source')).toHaveValue('example');
  await field('Until').fill('2026-12-01T21:00');
  await expect(area.getByRole('alert')).toHaveCount(0);
  await button('Search').click();
  await expect(area.getByText(/Choose Search to apply/)).toHaveCount(0);
  await expect(total).toHaveText('2');
  await button('Hunt').click();
  await page.reload();
  await expect(button('Hunt')).toHaveAttribute('aria-pressed', 'true');
  await button('Event log').click();
  await expect(field('Source')).toHaveValue('');
  await expect(total).toHaveText('2');
  await fits(page);
});

test('retry the event list and volume independently and ignore older responses', async ({
  desk,
  page,
}) => {
  await sample(desk.app);
  const { button, field, total, records, area } = controls(page);
  await page.route('**/capabilities/events.volume', (r) => r.abort(), { times: 1 });
  await page.goto(desk.origin + '/events');
  await expect(button('Retry totals')).toBeVisible();
  await expect(records).toHaveCount(26);
  await button('Retry totals').click();
  await expect(total).toHaveText('90');
  await page.route('**/capabilities/events.search', (r) => r.abort(), { times: 1 });
  await field('Source').fill('storefront');
  await button('Search').click();
  await expect(button('Retry search')).toBeVisible();
  await expect(total).toHaveText('90');
  await button('Retry search').click();
  await expect(records).toHaveCount(26);
  const release = Promise.withResolvers<void>();
  await page.route(
    '**/capabilities/events.volume',
    async (r) => {
      const res = await r.fetch();
      await release.promise;
      await r.fulfill({ response: res });
    },
    { times: 1 }
  );
  try {
    await field('Source').fill('missing');
    await button('Search').click();
    await expect(area.getByText('Counting events...')).toBeVisible();
    await expect(area).toContainText('No event matches this search.');
    await button('Clear').click();
    await expect(total).toHaveText('90');
  } finally {
    release.resolve();
  }
  await expect(records).toHaveCount(26);
  await expect(total).toHaveText('90');
  await expect(area.getByRole('alert')).toHaveCount(0);
  await fits(page);
});

test.describe('local clock changes', () => {
  test.use({ timezoneId: 'America/Denver', locale: 'en-US' });
  test('disambiguate repeated times and recover from a missing hour', async ({ desk, page }) => {
    const { area, slider, button, total, field, volume } = controls(page);
    await desk.app`insert into events(ingest_key,at,source,actor_kind,action,outcome)
      values ('before','2026-11-01 07:58Z','example','system','read','success'),
             ('after','2026-11-01 08:01Z','example','system','read','failure')`;
    await page.goto(desk.origin + '/events');
    await expect(total).toHaveText('2');
    await expect(slider).toHaveAttribute('aria-valuetext', /GMT-7.*GMT-7/);
    await expect(button('Filter interval')).toBeDisabled();
    await expect(volume).toContainText('These clock times overlap');
    await slider.press('Home');
    await expect(button('Filter interval')).toBeEnabled();
    await slider.press('ArrowRight');
    await expect(slider).toHaveAttribute('aria-valuetext', /GMT-6.*GMT-7/);
    await expect(button('Filter interval')).toBeDisabled();
    await slider.press('Home');
    await button('Filter interval').press('Enter');
    await expect(total).toHaveText('1');
    await expect(field('From')).toHaveValue('2026-11-01T01:58');
    await expect(field('Until')).toHaveValue('2026-11-01T01:59');
    await button('Restore previous dates').click();
    await expect(total).toHaveText('2');
    await field('From').fill('2026-03-08T02:30');
    await expect(area.getByRole('alert')).toContainText('Choose valid dates');
    await expect(button('Search')).toBeDisabled();
    await field('From').fill('2026-03-08T03:30');
    await expect(button('Search')).toBeEnabled();
    await button('Search').click();
    await expect(total).toHaveText('2');
    await expect(area.getByRole('alert')).toHaveCount(0);
    await fits(page);
  });
});

test('replace a pending event search by keyboard or button and keep the latest result', async ({
  desk,
  page,
}) => {
  await desk.app`insert into events(ingest_key,at,source,actor_kind,action,outcome)
    values ('initial',now(),'earlier','system','read','success'),
           ('current',now(),'latest','system','read','success')`;
  const { area, button, field, total, records } = controls(page);
  const source = field('Source');
  const rows = area.getByRole('table', { name: 'Events', exact: true });
  const launch = Promise.withResolvers<void>();
  const edited = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  const initialDone = Promise.withResolvers<void>();
  const editedDone = Promise.withResolvers<void>();
  let calls = 0;
  await page.route('**/capabilities/events.search', async (route) => {
    const attempt = ++calls;
    if (attempt > 2) return route.continue();
    const response = await route.fetch();
    if (attempt === 1) launch.resolve();
    else edited.resolve();
    await release.promise;
    if (attempt === 1) await route.fulfill({ response });
    else await route.fulfill({ status: 503, json: { error: { code: 'internal' } } });
    if (attempt === 1) initialDone.resolve();
    else editedDone.resolve();
  });
  try {
    await page.goto(desk.origin + '/events');
    await launch.promise;
    await expect(button('Searching...')).toBeDisabled();
    await source.fill('earlier');
    await expect(button('Search')).toBeEnabled();
    await source.press('Enter');
    await edited.promise;
    await expect(button('Searching...')).toBeDisabled();
    await expect(source).toBeFocused();
    await source.press('Enter');
    await source.fill('latest');
    await field('From').fill('2026-01-04T03:10');
    await field('Until').fill('2026-01-04T03:09');
    await expect(area.getByRole('alert')).toContainText('Choose valid dates');
    await expect(button('Search')).toBeDisabled();
    await field('From').fill('');
    await field('Until').fill('');
    await button('Search').click();
    await expect(rows).toContainText('latest');
    await expect(total).toHaveText('1');
    await expect(records).toHaveCount(2);
    await expect(button('Search')).toBeFocused();
    expect(calls).toBe(3);
  } finally {
    release.resolve();
  }
  await Promise.all([initialDone.promise, editedDone.promise]);
  await expect(rows).not.toContainText('earlier');
  await expect(button('Retry search')).toHaveCount(0);
  await expect(field('Source')).toHaveValue('latest');
  await expect(total).toHaveText('1');
  await expect(records).toHaveCount(2);
  await expect(button('Search')).toBeFocused();
  await source.fill('missing');
  await source.press('Enter');
  await expect(area).toContainText('No event matches this search.');
  await button('Clear').click();
  await expect(records).toHaveCount(3);
  await expect(total).toHaveText('2');
  await page.reload();
  await expect(records).toHaveCount(3);
  await expect(field('Source')).toHaveValue('');
  await fits(page);
});

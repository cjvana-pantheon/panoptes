import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import { expect, test } from './desk.js';
import { seedCase } from './investigator-fixture.js';

const action = (page: Page, name: string) => page.getByRole('button', { name, exact: true });
const field = (page: Page, name: string) => page.getByLabel(name, { exact: true });
const link = (page: Page, name: string) => page.getByRole('link', { name, exact: true });
async function fits(page: Page) {
  await page.evaluate(async () => {
    await document.fonts.ready;
  });
  await expect
    .poll(() =>
      page.evaluate(() =>
        [
          document.documentElement,
          ...document.querySelectorAll<HTMLElement>(
            '.desk-table[data-layout],.incident-search,.incident-cell'
          ),
        ]
          .filter((el) => el.scrollWidth > el.clientWidth + 1)
          .map((el) => el.className)
      )
    )
    .toEqual([]);
}
async function accessible(page: Page) {
  const check = await new AxeBuilder({ page })
    .include('main')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(
    check.violations.map((v) => [v.id, v.nodes[0]?.target, v.nodes[0]?.failureSummary])
  ).toEqual([]);
}

test('case queue combines search and ownership across pages, reload and detail navigation', async ({
  page,
  desk,
}) => {
  const id = await seedCase(desk.app, 'New checkout 5%_ review');
  await desk.app`update cases set assignee_account_id=${desk.accountId} where id=${id}`;
  await desk.app`insert into cases(title,written_by_kind,severity,last_alert_at)
 select 'Checkout item '||i,'system','medium',now()-interval '1 day' from generate_series(1,26) s(i)`;
  await page.goto(desk.origin + '/cases');
  const query = field(page, 'Case title or ID');
  await expect(page.getByTestId('case-row')).toHaveCount(25);
  await action(page, 'Next page').click();
  await expect(page.getByTestId('case-row')).toHaveCount(2);
  await page.reload();
  await expect(page.getByTestId('case-row')).toHaveCount(2);
  await action(page, 'Previous page').click();
  await expect(page.getByTestId('case-row')).toHaveCount(25);
  await action(page, 'Next page').click();
  await expect(page.getByTestId('case-row')).toHaveCount(2);
  await query.fill('5%_ REVIEW');
  await query.press('Enter');
  await expect(page.getByTestId('case-row')).toHaveCount(1);
  await expect(action(page, 'Previous page')).toHaveCount(0);
  await field(page, 'Severity').selectOption('high');
  await field(page, 'Assigned to me').check();
  await expect(page.getByTestId('case-row')).toContainText('You');
  await expect(page).toHaveURL(desk.origin + '/cases');
  await link(page, 'New checkout 5%_ review').click();
  await expect(page.getByTestId('case-assignee')).toHaveText('You');
  await expect(page.getByText('Sign-in pattern', { exact: true })).toBeVisible();
  await link(page, 'Back to cases').click();
  await expect(query).toHaveValue('5%_ REVIEW');
  await page.reload();
  await expect(field(page, 'Assigned to me')).toBeChecked();
  await expect(field(page, 'Severity')).toHaveValue('high');
  await expect(page.getByTestId('case-row')).toHaveCount(1);
  await action(page, 'Clear filters').click();
  await expect(query).toHaveValue('');
  await expect(field(page, 'Severity')).toHaveValue('');
  await expect(field(page, 'Assigned to me')).not.toBeChecked();
  await query.fill(id);
  await action(page, 'Search').click();
  await expect(page.getByTestId('case-row')).toHaveCount(1);
  await field(page, 'Status').selectOption('closed');
  await expect(page.getByText('No case matches these filters.')).toBeVisible();
  await action(page, 'Clear filters').click();
  await expect(page.getByTestId('case-row')).toHaveCount(25);
  await fits(page);
});
test('find a rule by name or literal key, inspect the case, then return to the source filters', async ({
  page,
  desk,
}) => {
  const id = await seedCase(desk.app, 'Account review');
  await desk.app`update detections set key='checkout_receipt', title='Check transfer 5%_' where id in (select detection_id from alerts where case_id=${id})`;
  await desk.app`update alerts set summary='Review export' where case_id=${id}`;
  await desk.app`insert into alerts(detection_id,severity,first_event_at,last_event_at)
 select id,'low',now(),now() from detections where key='checkout_receipt'`;
  await page.goto(desk.origin + '/alerts');
  const query = field(page, 'Rule name or key');
  await expect(page.getByTestId('alert-row')).toHaveCount(2);
  await expect(page.getByText('No case', { exact: true })).toBeVisible();
  await query.fill('5%_');
  await field(page, 'Severity').selectOption('high');
  await field(page, 'State').selectOption('new');
  await expect(page.getByTestId('alert-row')).toContainText('Review export');
  await link(page, 'Open case').click();
  await expect(page).toHaveURL(desk.origin + '/cases/' + id);
  await expect(page.getByText('Check transfer 5%_', { exact: true })).toBeVisible();
  await page.goBack();
  await expect(query).toHaveValue('5%_');
  await page.reload();
  await expect(field(page, 'Severity')).toHaveValue('high');
  await expect(page).toHaveURL(desk.origin + '/alerts');
  await query.fill('CHECKOUT_r');
  await query.press('Enter');
  await expect(page.getByTestId('alert-row')).toContainText('checkout_receipt');
  await query.fill('5____');
  await action(page, 'Search').click();
  await expect(page.getByText('No alert matches these filters.')).toBeVisible();
  await action(page, 'Clear filters').click();
  await expect(query).toHaveValue('');
  await expect(page.getByTestId('alert-row')).toHaveCount(2);
  await fits(page);
});
test('loaded rows stay readable with long names, empty subjects, denied reads and delayed results', async ({
  page,
  desk,
}) => {
  const id = await seedCase(desk.app, 'Checkout ' + 'x'.repeat(220));
  const [user] = await desk.app<
    { id: string }[]
  >`insert into accounts(email,role,display_name) values('owner@example.test','member',${'Owner' + 'z'.repeat(100)}) returning id`;
  await desk.app`update cases set assignee_account_id=${user!.id} where id=${id}`;
  await desk.app`update detections set title=${'Checkout' + 'z'.repeat(120)} where id in (select detection_id from alerts where case_id=${id})`;
  await desk.app`update alerts set summary=${'Receipt' + 'y'.repeat(360)} where case_id=${id}`;
  const normal = page.viewportSize()!;
  for (const screen of ['cases', 'alerts'] as const) {
    await page.goto(desk.origin + '/' + screen);
    const row = page.getByTestId(screen === 'cases' ? 'case-row' : 'alert-row');
    await expect(row).toContainText(screen === 'cases' ? 'Ownerzz' : 'Receiptyy');
    const url = '**/capabilities/' + screen + '.search';
    const release = Promise.withResolvers<void>();
    await page.route(
      url,
      async (route) => {
        await release.promise;
        await route.fulfill({
          status: 403,
          json: { error: { code: 'forbidden', message: 'Not permitted' } },
        });
      },
      { times: 1 }
    );
    await action(page, 'Refresh').click();
    try {
      await expect(page.getByText('Loading...', { exact: true })).toBeVisible();
      await expect(row).toHaveCount(0);
    } finally {
      release.resolve();
    }
    await expect(page.getByRole('alert')).toBeVisible();
    await action(page, 'Refresh').click();
    await expect(row).toBeVisible();
    const input = field(page, screen === 'cases' ? 'Case title or ID' : 'Rule name or key');
    await input.fill('Q'.repeat(200));
    await expect(input).toHaveValue('Q'.repeat(160));
    await action(page, 'Clear filters').click();
    await expect(row).toBeVisible();
    for (const theme of ['dark', 'light'] as const) {
      await page.emulateMedia({ colorScheme: theme, reducedMotion: 'reduce' });
      await accessible(page);
    }
    for (const w of normal.width === 390 ? [320, 360, 390, 520] : [normal.width, 1024, 1280]) {
      await page.setViewportSize({ width: w, height: normal.height });
      await fits(page);
    }
    await page.setViewportSize(normal);
  }
});

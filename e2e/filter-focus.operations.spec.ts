import type { Page } from '@playwright/test';
import { test, expect } from './desk.js';
import { expectQueueField } from './queue-field.js';

const control = (page: Page, name: string) => page.getByRole('button', { name, exact: true });
const box = (page: Page, name: string) => page.getByRole('searchbox', { name, exact: true });

test('keep filter captions above their values and inside their native select targets', async ({
  page,
  desk,
}) => {
  const viewport = page.viewportSize();
  for (const [route, tab, names] of [
    ['work', '', ['Ticket type', 'Severity', 'Due']],
    ['findings', '', ['Severity', 'Source', 'Scanner family']],
    ['findings', 'All findings', ['Severity', 'Source', 'Scanner family', 'Status']],
    ['workspaces', '', ['Show']],
    ['workspaces', 'Component index', ['Coverage']],
    ['alerts', '', ['State', 'Severity']],
    ['cases', '', ['Status', 'Severity']],
  ] as const) {
    // Include a 320 px window with 15 px reserved for a vertical scrollbar.
    if (viewport?.width === 390)
      await page.setViewportSize({ ...viewport, width: route === 'findings' ? 305 : 320 });
    await page.goto(desk.origin + '/' + route);
    if (tab) await control(page, tab).press('Enter');
    const filters = page.locator('.queue-filters select');
    await expect(filters).toHaveCount(names.length);
    await page.evaluate(() => document.fonts.ready.then(() => undefined));
    for (const name of names) {
      const choice = page.getByRole('combobox', { name, exact: true });
      await expectQueueField(choice, [route, tab, name].filter(Boolean).join(' '));
    }
  }
});

for (const [route, field, action, tab] of [
  ['work', 'Search work', 'Reset filters'],
  ['alerts', 'Rule name or key', 'Clear filters'],
  ['cases', 'Case title or ID', 'Clear filters'],
  ['findings', 'Title or rule', 'Reset'],
  ['intake', 'Search reports', 'Clear filters'],
  ['workspaces', 'Repository or path', 'Clear'],
  ['workspaces', 'Name or version', 'Clear', 'Component index'],
] as const) {
  test('return keyboard focus to ' + field + ' after clearing the list', async ({ page, desk }) => {
    await page.goto(desk.origin + '/' + route);
    if (tab) await control(page, tab).press('Enter');
    const query = box(page, field);
    await query.fill('missing sample');
    await query.press('Enter');
    const reset = control(page, action);
    await reset.press('Space');
    await expect(query).toHaveValue('');
    await expect(query).toBeFocused();
    await expect(query).toBeInViewport();
    expect(await query.evaluate((input) => input.getBoundingClientRect().top)).toBeGreaterThan(48);
    await page.keyboard.type('second');
    await expect(query).toHaveValue('second');
    await expect(page).toHaveURL(desk.origin + '/' + route);
  });
}

for (const [route, name, operation] of [
  ['work', 'Refresh', 'workflow.tickets'],
  ['intake', 'Filter history', 'intake.history'],
] as const) {
  test(
    'keep ' + name + ' focused and suppress reactivation during a pending request',
    async ({ page, desk }) => {
      await page.goto(desk.origin + '/' + route);
      const run = control(page, name);
      await expect(run).toBeEnabled();
      const held = Promise.withResolvers<void>();
      let requests = 0;
      await page.route('**/capabilities/' + operation, async (route) => {
        requests++;
        await held.promise;
        await route.continue();
      });
      try {
        await run.press('Enter');
        await expect(run).toBeDisabled();
        await expect(run).toBeFocused();
        await page.keyboard.press('Enter');
        await page.keyboard.press('Space');
        await expect.poll(() => requests).toBe(1);
      } finally {
        held.resolve();
      }
      await expect(run).toBeEnabled();
      await expect(run).toBeFocused();
      expect(requests).toBe(1);
    }
  );
}

test.describe('touch reset', () => {
  test.use({ hasTouch: true });
  test('a tap leaves results visible and a hardware key still focuses search', async ({
    page,
    desk,
  }) => {
    await page.goto(desk.origin + '/work');
    const search = box(page, 'Search work');
    const due = page.getByLabel('Due', { exact: true });
    const clear = control(page, 'Reset filters');
    await due.selectOption('week');
    await clear.tap();
    await expect(due).toHaveValue('');
    await expect(search).not.toBeFocused();
    await due.selectOption('week');
    await clear.press('Enter');
    await expect(search).toBeFocused();
  });
});

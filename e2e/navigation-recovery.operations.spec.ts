import { readFile } from 'node:fs/promises';
import type { Page } from '@playwright/test';
import { invoke, type Ctx } from '@panoptes/capabilities';
import { z } from 'zod';
import { expect, test, waitForDestination } from './desk.js';
import { directoryOpener, expectCurrent, items, openDirectory } from './screens.js';

const desktop = (page: Page) => (page.viewportSize()?.width ?? 0) >= 1024;
const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true });
const heading = (page: Page, name: string) =>
  page.getByRole('heading', { level: 1, name, exact: true });
const menu = directoryOpener;
const directory = (page: Page) => page.getByRole('dialog', { name: 'Find a page' });

async function choose(page: Page, name: string) {
  await openDirectory(page);
  await directory(page).getByRole('option', { name, exact: true }).click();
  await expect(directory(page)).toBeHidden();
}

test('recover from a missing page through the directory without accepting unfinished text', async ({
  page,
  desk,
}) => {
  if (desktop(page)) test.setTimeout(120_000);
  await page.goto(desk.origin + '/missing');
  await expect(heading(page, 'Page not found')).toBeVisible();
  const dialog = directory(page);
  const filter = dialog.getByLabel('Filter pages');
  await openDirectory(page);
  await expect(filter).toBeFocused();
  await dialog.click({ position: { x: 12, y: 12 } });
  await expect(dialog).toBeVisible();
  await page.mouse.click(2, 2);
  await expect(dialog).toBeHidden();
  await expect(menu(page)).toBeFocused();
  await openDirectory(page, 'Enter');
  await filter.fill('jobs');
  // Arrow keys and Enter belong to the input method during composition.
  for (const key of ['ArrowDown', 'ArrowUp', 'Enter']) {
    await filter.dispatchEvent('keydown', { key, isComposing: true });
    await expect(filter).toBeFocused();
    await expect(filter).toHaveValue('jobs');
  }
  await filter.press('Enter');
  await expect(heading(page, 'Jobs')).toBeVisible();
  await page.goBack();
  await expect(heading(page, 'Page not found')).toBeVisible();
  await choose(page, 'Rundown');
  await expect(heading(page, 'Rundown')).toBeVisible();

  // shell.operations already walks the Pages dialog below the desktop breakpoint.
  if (desktop(page)) {
    for (const item of [...items.slice(1), ...items.slice(0, 1)]) {
      await choose(page, item.title);
      await waitForDestination(heading(page, item.title));
      await expect(page).toHaveURL(desk.origin + '/' + item.name);
      await expectCurrent(page, item.title);
    }
  }
});

test('open a destination in another tab and retain the original directory and history', async ({
  page,
  desk,
}) => {
  await page.goto(desk.origin + '/signin');
  await expect(heading(page, 'Rundown')).toBeVisible();
  await expect(page).toHaveURL(desk.origin + '/');
  await openDirectory(page);
  const jobs = directory(page).getByRole('option', { name: 'Jobs', exact: true });
  const [other] = await Promise.all([
    page.context().waitForEvent('page', { timeout: 10_000 }),
    jobs.click({ modifiers: ['ControlOrMeta'] }),
  ]);
  await expect(heading(other, 'Jobs')).toBeVisible();
  await other.close();
  await expect(page).toHaveURL(desk.origin + '/');
  await expect(jobs).toBeVisible();
  await jobs.click();
  await expect(heading(page, 'Jobs')).toBeVisible();
  await page.goBack();
  await expect(heading(page, 'Rundown')).toBeVisible();
});

test('mark the current area and name each one on the collapsed sidebar', async ({ page, desk }) => {
  await page.goto(desk.origin + '/jobs');
  await expect(heading(page, 'Jobs')).toBeVisible();
  if (!desktop(page)) {
    await openDirectory(page);
    const filter = page.getByLabel('Filter pages');
    const jobs = directory(page).getByRole('option', { name: 'Jobs', exact: true });
    await expect(jobs).toHaveAttribute('aria-current', 'page');
    await filter.press('ArrowUp');
    await expect(filter).toBeFocused();
    await expect(jobs).toHaveAttribute('aria-selected', 'true');
    await expect(jobs).toBeInViewport();
    await filter.press('ArrowUp');
    await expect(
      directory(page).getByRole('option', { name: 'Audit log', exact: true })
    ).toHaveAttribute('aria-selected', 'true');
    await page.keyboard.press('Escape');
    await expect(menu(page)).toBeFocused();
    return;
  }
  const side = page.getByRole('navigation', { name: 'Main' });
  const link = (name: string) => side.getByRole('link', { name, exact: true });
  const hint = page.locator('.nav-hint');
  await expect(link('Settings')).toHaveAttribute('aria-current', 'true');
  await choose(page, 'Rundown');
  await expect(link('Rundown')).toHaveAttribute('aria-current', 'page');
  await expect(link('Settings')).not.toHaveAttribute('aria-current');
  await page.goBack();
  await expect(link('Settings')).toHaveAttribute('aria-current', 'true');
  await link('Settings').hover();
  await expect(hint).toHaveCount(0);
  await button(page, 'Collapse sidebar').click();
  await link('Settings').hover();
  await expect(hint).toHaveText('Settings');
  await link('Reports').hover();
  await expect(hint).toHaveText('Reports');
  await menu(page).hover();
  await expect(hint).toHaveCount(0);
  await link('Reports').focus();
  await expect(hint).toHaveText('Reports');
  await page.keyboard.press('Tab');
  await expect(link('Settings')).toBeFocused();
  await expect(hint).toHaveText('Settings');
  await page.keyboard.press('Escape');
  await expect(hint).toHaveCount(0);
  await expect(link('Settings')).toBeFocused();
  await link('Reports').hover();
  await expect(hint).toHaveText('Reports');
  await link('Rundown').press('Enter');
  await expect(heading(page, 'Rundown')).toBeVisible();
  await expect(hint).toHaveCount(0);
  await button(page, 'Expand sidebar').click();
  await link('Rundown').hover();
  await expect(hint).toHaveCount(0);
});

test('table density closes on keyboard exit and respects removal in a second tab', async ({
  page,
  desk,
  context,
}) => {
  await page.goto(desk.origin);
  const density = button(page, 'Table density');
  const html = page.locator('html');
  await density.press('Enter');
  await button(page, 'Compact').press('Tab');
  await expect(page.getByRole('banner').getByRole('link', { name: /Inbox/ })).toBeFocused();
  await expect(density).toHaveAttribute('aria-expanded', 'false');
  await density.press('Enter');
  await density.press('Shift+Tab');
  await expect(density).toHaveAttribute('aria-expanded', 'false');
  await expect(density).not.toBeFocused();
  await density.press('Enter');
  await button(page, 'Compact').press('Enter');
  await expect(html).toHaveAttribute('data-density', 'compact');
  const other = await context.newPage();
  await other.goto(desk.origin);
  await expect(other.locator('html')).toHaveAttribute('data-density', 'compact');
  await other.evaluate(() => localStorage.removeItem('desk.density'));
  await expect(html).toHaveAttribute('data-density', 'comfortable');
  await other.close();
});

test('use appearance controls while local preferences are unavailable', async ({ page, desk }) => {
  await page.addInitScript(() => {
    Object.defineProperty(window, 'localStorage', {
      get() {
        throw new DOMException('Storage unavailable', 'SecurityError');
      },
    });
  });
  await page.goto(desk.origin);
  const html = page.locator('html');
  await expect(heading(page, 'Rundown')).toBeVisible();
  await expect(html).toHaveAttribute('data-density', 'comfortable');
  await button(page, 'Table density').click();
  await button(page, 'Compact').click();
  await expect(html).toHaveAttribute('data-density', 'compact');
  if (desktop(page)) await button(page, 'Collapse sidebar').click();
  await choose(page, 'Jobs');
  await expect(heading(page, 'Jobs')).toBeVisible();
  await expect(html).toHaveAttribute('data-density', 'compact');
  if (desktop(page)) {
    await button(page, 'Expand sidebar').click();
    await button(page, 'Collapse sidebar').click();
  }
  await page.reload();
  await expect(heading(page, 'Jobs')).toBeVisible();
  await expect(html).toHaveAttribute('data-density', 'comfortable');
  if (desktop(page)) await expect(button(page, 'Collapse sidebar')).toBeVisible();
});

test('keep the overview readable offline and restore it after a print preview', async ({
  page,
  desk,
  context,
}) => {
  await page.goto(desk.origin + '/overview');
  const contents = page.getByRole('heading', { name: 'Connect your first workspace' });
  const header = page.getByRole('banner');
  const warning = page
    .getByRole('status')
    .filter({ hasText: 'Offline. Reconnect before saving changes.' });
  await expect(contents).toBeVisible();
  await context.setOffline(true);
  try {
    await expect(warning).toBeVisible();
    await page.keyboard.press('End');
    await expect(warning).toBeInViewport();
    await openDirectory(page);
    await expect(directory(page)).toBeVisible();
    await page.keyboard.press('Escape');
  } finally {
    await context.setOffline(false);
  }
  await expect(warning).toHaveCount(0);
  await expect(contents).toBeVisible();
  const refreshed = page.waitForResponse('**/capabilities/overview.get');
  await button(page, 'Refresh').click();
  expect((await refreshed).ok()).toBe(true);
  await page.emulateMedia({ media: 'print' });
  await expect(header).toBeHidden();
  await expect(page.locator('aside.desk-side')).toBeHidden();
  await expect(page.getByRole('main')).toHaveCSS('max-width', 'none');
  await expect(contents).toBeVisible();
  await page.emulateMedia({ media: 'screen' });
  await expect(header).toBeVisible();
  await expect(heading(page, 'Trends')).toBeVisible();
});

test('announce a delayed page and recover through the directory if a different page fails to load', async ({
  page,
  desk,
}) => {
  const pending = Promise.withResolvers<void>();
  await page.route(
    '**/assets/jobs-*.js',
    async (route) => {
      await pending.promise;
      await route.continue();
    },
    { times: 1 }
  );
  // Keep both module preloading and the follow-up import unavailable for this page.
  await page.route('**/assets/reports-*.js', (route) => route.abort());
  await page.goto(desk.origin);
  await expect(heading(page, 'Rundown')).toBeVisible();
  try {
    await choose(page, 'Jobs');
    await expect(page.getByRole('status').filter({ hasText: 'Opening Jobs...' })).toBeVisible();
    await expect(heading(page, 'Rundown')).toBeHidden();
    await openDirectory(page);
    await expect(page.getByLabel('Filter pages')).toBeFocused();
    await page.keyboard.press('Escape');
  } finally {
    pending.resolve();
  }
  await expect(heading(page, 'Jobs')).toBeVisible();
  await choose(page, 'Reports');
  await expect(heading(page, 'This view could not load')).toBeVisible();
  await expect(button(page, 'Reload page')).toBeVisible();
  await choose(page, 'Rundown');
  await expect(heading(page, 'Rundown')).toBeVisible();
  await expect(heading(page, 'This view could not load')).toBeHidden();
});

test.describe('daily activity with touch input', () => {
  test.use({ hasTouch: true });
  test('inspect days by keyboard, tap and drag and compare the table in UTC', async ({
    page,
    desk,
  }) => {
    const ctx: Ctx = {
      db: desk.app,
      actor: { kind: 'account', id: desk.accountId, scopes: ['admin'] },
      now: () => new Date(),
    };
    const data = {
      repository: 'demo/store',
      workspace: 'apps/checkout',
      branch: 'main',
      commit_sha: 'a'.repeat(40),
      report: await readFile('examples/checkout.issues.json', 'utf8'),
    };
    const { digest } = z
      .object({ digest: z.string() })
      .parse(await invoke(ctx, 'intake.preview', data));
    await invoke(ctx, 'intake.apply', { ...data, digest });
    await page.goto(desk.origin + '/overview');
    const slider = page.getByRole('slider', { name: 'Inspect daily activity' });
    const activity = page.getByRole('region', { name: 'Finding activity' });
    const readout = activity.locator('.history-readout time');
    await expect(slider).toHaveAttribute('aria-valuetext', /2 opened, 0 closed/);
    await slider.press('ArrowLeft');
    await expect(slider).toHaveValue('12');
    await expect(slider).toHaveAttribute('aria-valuetext', /0 opened, 0 closed/);
    await slider.press('ArrowDown');
    await expect(slider).toHaveValue('11');
    await slider.press('Home');
    await slider.press('ArrowLeft');
    await expect(slider).toHaveValue('0');
    await slider.press('Escape');
    await expect(slider).not.toBeFocused();
    await expect(activity.locator('.history-latest')).toBeVisible();
    await expect(slider).toHaveValue('13');
    await button(page, 'View daily totals').tap();
    const rows = activity.getByRole('table').locator('tbody tr');
    await expect(rows).toHaveCount(14);
    const checkDay = async (index: number) => {
      await expect(slider).toBeFocused();
      await expect(slider).toHaveValue(String(index));
      await expect(activity.locator('.history-tip')).toBeVisible();
      const date = await rows.nth(index).locator('time').getAttribute('datetime');
      if (!date) throw new Error('Missing UTC date');
      await expect(readout).toHaveAttribute('datetime', date);
      await expect(readout).toContainText('UTC');
      await expect(activity.locator('.history-day[data-active="true"]')).toHaveCount(1);
      await expect(activity.locator('.history-day').nth(index)).toHaveAttribute(
        'data-active',
        'true'
      );
      await expect(rows.nth(index).getByRole('cell')).toHaveText([index === 13 ? '2' : '0', '0']);
    };
    await slider.scrollIntoViewIfNeeded();
    const box = await slider.boundingBox();
    if (!box) throw new Error('Missing activity slider');
    const point = (n: number) => ({
      x: box.x + (box.width * (n + 0.5)) / 14,
      y: box.y + box.height / 2,
    });
    await page.touchscreen.tap(point(2).x, point(2).y);
    await checkDay(2);
    // Playwright's tap API has no drag. Use native touch input in the test Chromium context.
    const input = await page.context().newCDPSession(page);
    try {
      const drag = async (from: number, to: number) => {
        await input.send('Input.dispatchTouchEvent', {
          type: 'touchStart',
          touchPoints: [point(from)],
        });
        for (let i = 1; i <= 5; i++) {
          await input.send('Input.dispatchTouchEvent', {
            type: 'touchMove',
            touchPoints: [point(from + ((to - from) * i) / 5)],
          });
        }
        await expect(slider, 'Day under the finger before releasing').toHaveValue(String(to));
        await input.send('Input.dispatchTouchEvent', { type: 'touchEnd', touchPoints: [] });
      };
      await drag(2, 0);
      await checkDay(0);
      await drag(0, 13);
    } finally {
      await input.detach();
    }
    await checkDay(13);
    await expect(slider).toHaveAttribute('aria-valuetext', /2 opened, 0 closed/);
    await button(page, 'Hide daily totals').tap();
    await expect(rows).toHaveCount(0);
    await expect(activity.locator('.history-latest')).toBeVisible();
    await slider.hover({ position: { x: 8, y: 15 } });
    await expect(activity.locator('.history-tip')).toBeVisible();
    await menu(page).hover();
    await expect(activity.locator('.history-latest')).toBeVisible();
  });
});

test('keep focus on the destination after the directory finishes closing', async ({
  page,
  desk,
}) => {
  await page.goto(desk.origin);
  await expect(heading(page, 'Rundown')).toBeVisible();
  await openDirectory(page, 'Enter');
  const dialog = directory(page);
  await expect(dialog.getByLabel('Filter pages')).toBeFocused();
  // The native close event can arrive after navigation has already moved focus.
  const closing = await dialog.evaluateHandle((element) => ({
    done: new Promise<void>((resolve) => {
      element.addEventListener('close', () => resolve(), { once: true });
    }),
  }));
  await dialog.getByLabel('Filter pages').fill('Jobs');
  await dialog.getByLabel('Filter pages').press('Enter');
  await closing.evaluate((event) => event.done);
  await expect(heading(page, 'Jobs')).toBeVisible();
  await expect(page.getByRole('main')).toBeFocused();
});

test('a pointer without native button focus restores the opener without taking shortcut focus', async ({
  page,
  desk,
}) => {
  await page.goto(desk.origin + '/intake');
  const input = page.getByLabel('Repository', { exact: true });
  const open = button(page, 'Try an example');
  const panel = page.getByRole('dialog', { name: 'Example reports' });
  await input.fill('sample/catalog');
  // A WebKit pointer activation can blur the field and leave focus on the document.
  // Dispatch on the icon without the browser's normal pointerdown focus transfer.
  await input.blur();
  await expect(page.locator('body')).toBeFocused();
  await open.locator('svg').dispatchEvent('click', { detail: 1 });
  await expect(panel).toBeVisible();
  const opaque = await panel.evaluate((element) =>
    element.getAnimations().every(({ effect }) => {
      if (!(effect instanceof KeyframeEffect)) return true;
      return effect.getKeyframes().every((frame) => Number(frame.opacity ?? 1) === 1);
    })
  );
  expect(opaque).toBe(true);
  await page.keyboard.press('Escape');
  await expect(panel).toBeHidden();
  await expect(open).toBeFocused();
  await expect(input).toHaveValue('sample/catalog');

  // Some engines focus the nearest focusable ancestor instead of the body.
  const main = page.getByRole('main');
  await main.focus();
  await expect(main).toBeFocused();
  await open.dispatchEvent('click', { detail: 1 });
  await expect(panel).toBeVisible();
  await panel.getByRole('button', { name: 'Back to import' }).click();
  await expect(open).toBeFocused();

  // A shortcut has no pointer trigger. Preserve the originating field.
  await input.press('Control+k');
  await expect(directory(page).getByLabel('Filter pages')).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(input).toBeFocused();
  await expect(input).toHaveValue('sample/catalog');
});

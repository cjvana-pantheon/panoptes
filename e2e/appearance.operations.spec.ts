import { readFile } from 'node:fs/promises';
import { test, expect, waitForDestination } from './desk.js';
import type { Page } from '@playwright/test';
const button = (p: Page, name: string) => p.getByRole('button', { name, exact: true });
const fits = async (p: Page) =>
  expect
    .poll(() => p.evaluate(() => document.documentElement.scrollWidth - innerWidth))
    .toBeLessThanOrEqual(1);
const theme = async (p: Page) => p.evaluate(() => getComputedStyle(document.body).backgroundColor);

test('restore table density across reloads, tabs and media changes, and collapse the sidebar', async ({
  page,
  desk,
  context,
}) => {
  await page.emulateMedia({ colorScheme: 'light', reducedMotion: 'reduce' });
  await page.goto(desk.origin);
  const density = (p: Page) => p.locator('html');
  const toggle = button(page, 'Table density');
  await expect(toggle).toBeVisible();
  const ink = await theme(page);
  const other = await context.newPage();
  await other.emulateMedia({ colorScheme: 'dark' });
  await other.goto(desk.origin + '/work');
  await expect(button(other, 'Table density')).toBeVisible();
  await expect.poll(() => theme(other)).toBe(ink);
  await toggle.click();
  await expect(button(page, 'Comfortable')).toHaveAttribute('aria-pressed', 'true');
  await button(page, 'Compact').press('Enter');
  await expect(toggle).toBeFocused();
  for (const p of [page, other])
    await expect(density(p)).toHaveAttribute('data-density', 'compact');
  await page.reload();
  await expect(toggle).toBeVisible();
  await expect(density(page)).toHaveAttribute('data-density', 'compact');
  await toggle.click();
  await expect(button(page, 'Compact')).toHaveAttribute('aria-pressed', 'true');
  await button(page, 'Comfortable').click();
  await expect(density(other)).toHaveAttribute('data-density', 'comfortable');
  await page.emulateMedia({ colorScheme: 'dark', reducedMotion: 'reduce' });
  await toggle.click();
  await button(page, 'Compact').press('Escape');
  await expect(toggle).toBeFocused();
  await expect.poll(() => theme(page)).toBe(ink);
  await toggle.click();
  // On a phone the open menu can cover the middle of the heading, never its start.
  await page.getByRole('heading', { level: 1 }).click({ position: { x: 4, y: 4 } });
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await fits(page);
  await other.close();
  if ((page.viewportSize()?.width ?? 0) >= 1024) {
    await button(page, 'Collapse sidebar').click();
    const expand = button(page, 'Expand sidebar');
    await expect(expand).toBeVisible();
    await page
      .getByRole('navigation', { name: 'Main' })
      .getByRole('link', { name: 'Reports', exact: true })
      .press('Enter');
    await expect(page.getByRole('heading', { name: 'Reports', exact: true })).toBeVisible();
    await page.reload();
    await expect(expand).toBeVisible();
    const side = page.getByRole('navigation', { name: 'Main' });
    expect((await side.boundingBox())?.width).toBeLessThan(80);
    await expand.click();
    await expect(button(page, 'Collapse sidebar')).toBeVisible();
    await page.reload();
    await expect(button(page, 'Collapse sidebar')).toBeVisible();
    expect((await side.boundingBox())?.width).toBeGreaterThan(180);
  } else await expect(button(page, 'Collapse sidebar')).toHaveCount(0);
  await fits(page);
});

test('check every example, download its source and return to untouched form without importing', async ({
  page,
  desk,
}) => {
  await page.goto(desk.origin + '/intake');
  const repo = page.getByLabel('Repository', { exact: true });
  await repo.fill('demo/shop');
  await page.route('**/capabilities/intake.preview', (r) => r.abort(), { times: 1 });
  const open = button(page, 'Try an example');
  await open.click();
  const dialog = page.getByRole('dialog', { name: 'Example reports' });
  await expect(dialog.getByRole('alert')).toContainText('could not be loaded');
  await button(page, 'Retry example').click();
  await expect(dialog.getByRole('status')).toContainText('2 issues');
  for (const [format, totals, filename] of [
    ['SARIF', '1 issue', 'checkout.sarif'],
    ['OpenGrep JSON', '1 issue', 'checkout.opengrep.json'],
    ['CycloneDX', '2 components', 'checkout.cyclonedx.json'],
    ['Issues v1', '2 issues', 'checkout.issues.json'],
  ] as const) {
    await button(page, format).click();
    await expect(dialog.getByRole('status')).toContainText(totals);
    await expect(button(page, format)).toHaveAttribute('aria-pressed', 'true');
    await expect(button(page, 'Import report')).toHaveCount(0);
    await dialog.getByText('View example JSON').click();
    const sample = await dialog.locator('pre').innerText();
    const local = await readFile('examples/' + filename, 'utf8');
    expect(JSON.parse(sample)).toEqual(JSON.parse(local));
    await fits(page);
    await dialog.getByText('View example JSON').click();
    const received = page.waitForEvent('download');
    await button(page, 'Download example').click();
    const file = await received;
    expect(file.suggestedFilename()).toBe(filename);
    expect(JSON.parse(await readFile(await file.path(), 'utf8'))).toEqual(JSON.parse(local));
  }
  await button(page, 'Back to import').click();
  await expect(open).toBeFocused();
  await expect(repo).toHaveValue('demo/shop');
  await open.press('Enter');
  await expect(dialog.getByRole('status')).toContainText('2 issues');
  await page.keyboard.press('Escape');
  await expect(dialog).toHaveCount(0);
  await expect(open).toBeFocused();
  await expect(repo).toHaveValue('demo/shop');
  expect(await desk.app`select id from intake_reports`).toHaveLength(0);
  expect(await desk.app`select id from findings`).toHaveLength(0);
});
test('filter live severity totals, inspect daily values and switch chart ranges', async ({
  page,
  desk,
}) => {
  const levels = ['critical', 'high', 'medium', 'low', 'info'];
  for (const level of levels)
    await desk.app`insert into cases(title,severity,written_by_kind) values (${'Review ' + level},${level},'system')`;
  const source = {
    repository: 'orchard/storefront',
    workspace: 'apps/checkout',
    branch: 'main',
    commit_sha: 'a'.repeat(40),
    report: await readFile('examples/checkout.issues.json', 'utf8'),
  };
  const send = async (name: string, payload: object) => {
    const reply = await page.request.post(desk.origin + '/api/v1/capabilities/' + name, {
      headers: { origin: desk.origin },
      data: payload,
    });
    expect(reply.ok()).toBe(true);
    return ((await reply.json()) as { result: { digest: string } }).result;
  };
  const preview = await send('intake.preview', source);
  await send('intake.apply', { ...source, digest: preview.digest });
  await page.goto(desk.origin + '/overview');
  const slider = page.getByRole('slider', { name: 'Inspect daily activity' });
  await expect(slider).toHaveAttribute('aria-valuetext', /2 opened, 0 closed/);
  await slider.press('Home');
  await expect(slider).toHaveValue('0');
  await slider.press('ArrowRight');
  await expect(slider).toHaveValue('1');
  await expect(slider).toHaveAttribute('aria-valuetext', /0 opened, 0 closed/);
  await expect(page.locator('.history-tip')).toBeVisible();
  await slider.press('End');
  await expect(slider).toHaveAttribute('aria-valuetext', /2 opened, 0 closed/);
  await slider.press('Escape');
  await expect(page.locator('.history-tip')).toHaveCount(0);
  await slider.hover({ position: { x: 10, y: 12 } });
  await expect(page.locator('.history-tip')).toBeVisible();
  await slider.click({ position: { x: 20, y: 45 } });
  await expect(slider).not.toHaveValue('13');
  for (const range of [30, 7, 14]) {
    await button(page, range + 'd, ' + range + ' days').click();
    await expect(button(page, range + 'd, ' + range + ' days')).toHaveAttribute(
      'aria-pressed',
      'true'
    );
    await expect(slider).toHaveAttribute('max', String(range - 1));
    await button(page, 'View daily totals').click();
    await expect(page.getByRole('table').locator('tbody tr')).toHaveCount(range);
    await button(page, 'Hide daily totals').click();
    await fits(page);
  }
  for (const level of levels) {
    const total = level === 'high' || level === 'medium' ? 2 : 1;
    await button(
      page,
      level.charAt(0).toUpperCase() + level.slice(1) + ' ' + total + ' view work'
    ).click();
    const severity = page.getByLabel('Severity', { exact: true });
    await expect(severity).toHaveValue(level);
    await expect(button(page, 'All work')).toHaveAttribute('aria-pressed', 'true');
    await expect(page.getByRole('link', { name: 'Review ' + level, exact: true })).toBeVisible();
    await page.reload();
    await waitForDestination(severity);
    await expect(severity).toHaveValue(level);
    await button(page, 'Reset filters').click();
    await expect(severity).toHaveValue('');
    await page.goBack();
    await waitForDestination(page.getByRole('heading', { name: 'Trends', level: 1, exact: true }));
  }
  await page.getByRole('link', { name: 'Import report', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'CI reports', exact: true })).toBeVisible();
});

test('menu, unread total and account stay usable at 320px with enlarged text', async ({
  page,
  desk,
}) => {
  await page.setViewportSize({ width: 320, height: 760 });
  await page.route('**/capabilities/notifications.count', (r) =>
    r.fulfill({ json: { result: { unread: 105 } } })
  );
  await page.goto(desk.origin + '/cases');
  const inbox = page.getByRole('link', { name: /Inbox, 105 unread/ }).first();
  await expect(inbox).toBeVisible();
  await page.addStyleTag({ content: 'html{font-size:200% !important}' });
  const bounds = async (target: ReturnType<Page['locator']>) => {
    const box = await target.boundingBox();
    if (!box) throw new Error('The control is missing.');
    expect(box.x).toBeGreaterThanOrEqual(0);
    expect(box.x + box.width).toBeLessThanOrEqual(320.5);
    expect(box.width).toBeGreaterThanOrEqual(44);
    expect(box.height).toBeGreaterThanOrEqual(44);
  };
  const density = button(page, 'Table density');
  const account = page.getByRole('button', { name: /Account menu for/ });
  const home = page.getByRole('banner').getByRole('link', { name: 'Panoptes', exact: true });
  for (const target of [button(page, 'Open menu'), home, inbox, density, account])
    await bounds(target);
  await expect(home.locator('.panoptes-brand-name')).toBeInViewport({ ratio: 1 });
  await density.click();
  // The opening translation can briefly round a 44px Chromium box down by a fraction.
  await page.getByRole('group', { name: 'Choose table density' }).evaluate(async (menu) => {
    await Promise.allSettled(menu.getAnimations().map((motion) => motion.finished));
  });
  for (const label of ['Comfortable', 'Compact']) await bounds(button(page, label));
  await button(page, 'Compact').click();
  await expect(density).toBeFocused();
  await account.click();
  await expect(page.getByRole('button', { name: 'Usage sharing' })).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(account).toBeFocused();
  await fits(page);
});

test('enforce dark-only chrome after reload, OS changes and legacy settings at docked width', async ({
  page,
  desk,
}) => {
  await page.setViewportSize({ width: 717, height: 789 });
  await page.emulateMedia({ colorScheme: 'light', reducedMotion: 'reduce' });
  await page.addInitScript(() => localStorage.setItem('desk.palette', 'light'));
  await page.goto(desk.origin);
  const html = page.locator('html');
  await expect(page.getByRole('heading', { name: 'Rundown', exact: true })).toBeVisible();
  await expect(html).toHaveCSS('color-scheme', 'dark');
  const background = await theme(page);
  expect(background).toBe('rgb(10, 10, 11)');
  await expect(page.locator('meta[name="theme-color"]')).toHaveAttribute('content', '#0a0a0b');
  await expect(
    page.getByRole('button', { name: /Display settings|Use device|Light|Dark/ })
  ).toHaveCount(0);
  await button(page, 'Table density').click();
  await expect(
    page.getByRole('group', { name: 'Choose table density' }).getByRole('button')
  ).toHaveCount(2);
  await button(page, 'Compact').press('Enter');
  await expect(html).toHaveAttribute('data-density', 'compact');
  for (const scheme of ['dark', 'light'] as const) {
    await page.emulateMedia({ colorScheme: scheme });
    await page.reload();
    await expect(button(page, 'Table density')).toBeVisible();
    await expect(html).toHaveCSS('color-scheme', 'dark');
    expect(await theme(page)).toBe(background);
    await expect(html).toHaveAttribute('data-density', 'compact');
    await fits(page);
  }
});

test('the live Panoptes sentinel mark and wordmark stay visible and return home at every breakpoint', async ({
  page,
  desk,
}) => {
  await page.route('**/capabilities/notifications.count', (r) =>
    r.fulfill({ json: { result: { unread: 105 } } })
  );
  await page.goto(desk.origin + '/work');
  const banner = page.getByRole('banner');
  const home = banner.getByRole('link', { name: 'Panoptes', exact: true });
  const mark = home.locator('.panoptes-sentinel-mark');
  const name = home.locator('.panoptes-brand-name');
  await expect(banner.getByRole('link', { name: /Inbox, 105 unread/ })).toBeVisible();
  await expect(home.locator('img')).toHaveCount(0);
  await expect(mark).toHaveCount(1);
  await expect(home).toHaveAttribute('href', '/');
  await page.evaluate(() => document.fonts.ready);
  await expect(name).toHaveCSS('font-family', /Inter/);
  await expect(name).toHaveCSS('font-weight', '600');
  for (const width of [320, 360, 383, 384, 390, 640, 641, 717, 820, 1023, 1024, 1440]) {
    await page.setViewportSize({ width, height: 800 });
    const size = width <= 640 ? '14px' : '16px';
    await expect(name).toHaveCSS('font-size', size);
    await expect(name).toBeInViewport({ ratio: 1 });
    await expect(mark).toBeInViewport({ ratio: 1 });
    const visible = await name.evaluate((el) => {
      const rect = el.getBoundingClientRect();
      return (
        rect.width > 35 &&
        rect.height >= 12 &&
        [rect.left + 2, rect.right - 2].every(
          (x) => document.elementFromPoint(x, rect.top + rect.height / 2) === el
        )
      );
    });
    expect(visible, 'visible text at ' + width).toBe(true);
    const overlap = await home.evaluate((el) => {
      const link = el.getBoundingClientRect();
      return Array.from(el.closest('header')!.querySelectorAll('button,a')).some((other) => {
        const r = other.getBoundingClientRect();
        return (
          other !== el &&
          r.width > 0 &&
          r.right > link.left &&
          r.left < link.right &&
          r.bottom > link.top &&
          r.top < link.bottom
        );
      });
    });
    expect(overlap, 'header controls at ' + width).toBe(false);
  }
  await button(page, 'Collapse sidebar').click();
  await home.press('Enter');
  await expect(page.getByRole('heading', { name: 'Rundown', exact: true })).toBeVisible();
  await expect(button(page, 'Expand sidebar')).toBeVisible();
  await page.emulateMedia({ forcedColors: 'active' });
  await page.setViewportSize({ width: 320, height: 760 });
  await page.goBack();
  await expect(home).toBeVisible();
  await expect(name).toBeInViewport({ ratio: 1 });
  await expect(mark).toBeInViewport({ ratio: 1 });
  await home.click();
  await expect(page.getByRole('heading', { name: 'Rundown', exact: true })).toBeVisible();
});

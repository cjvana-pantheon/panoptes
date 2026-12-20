import AxeBuilder from '@axe-core/playwright';
import { test, expect } from './desk.js';

test('sign in without a plan and copy only the setup example, including clipboard denial', async ({
  page,
  desk,
  context,
}) => {
  await context.clearCookies();
  await page.goto(desk.origin);
  const summary = page.getByText('Setting up this installation?');
  const copy = page.getByRole('button', { name: 'Copy command' });
  await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible();
  await expect(page.getByText(/review cases without connecting/)).toBeVisible();
  await expect(copy).toBeHidden();
  await summary.press('Enter');
  await expect(copy).toBeVisible();
  await context.grantPermissions(['clipboard-write', 'clipboard-read'], { origin: desk.origin });
  await copy.press('Enter');
  await expect(page.getByRole('status')).toHaveText('Command copied.');
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(
    await page.getByRole('code').textContent()
  );
  await summary.press('Space');
  await expect(copy).toBeHidden();
  await summary.click();
  await expect(page.getByRole('status')).toBeEmpty();
  await page.evaluate(() => Object.defineProperty(navigator, 'clipboard', { value: undefined }));
  await copy.click();
  await expect(page.getByRole('status')).toContainText('copy it manually');
  await page.getByRole('code').focus();
  await expect(page.getByRole('code')).toBeFocused();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)
  ).toBeLessThanOrEqual(1);
  expect((await new AxeBuilder({ page }).analyze()).violations.map((v) => v.id)).toEqual([]);
  await page.reload();
  await expect(summary).toBeVisible();
  await expect(copy).toBeHidden();
});

test('copy a plain link request locally, recover from clipboard denial and keep setup separate', async ({
  page,
  desk,
  context,
}) => {
  await context.clearCookies();
  const text = 'Please send me a new one-time sign-in link for Panoptes.';
  const requests: string[] = [];
  page.on('request', (r) => {
    if (r.method() !== 'GET' || !r.url().startsWith(desk.origin + '/')) requests.push(r.method());
  });
  await page.goto(desk.origin + '/signin');
  const copy = page.getByRole('button', { name: 'Copy access request' });
  const heading = page.getByRole('heading', { name: 'Sign in', exact: true });
  await expect(copy).toBeVisible();
  await page.evaluate(() => document.fonts.ready);
  const y = async () =>
    heading.evaluate((node) => Math.round(node.getBoundingClientRect().top + window.scrollY));
  const initial = await y();
  await page.evaluate(() =>
    Object.defineProperty(navigator, 'clipboard', { value: undefined, configurable: true })
  );
  await copy.press('Enter');
  const fallback = page.getByText(text, { exact: true });
  await expect(fallback).toBeVisible();
  await copy.press('Tab');
  await expect(fallback).toBeFocused();
  await context.grantPermissions(['clipboard-write', 'clipboard-read'], { origin: desk.origin });
  await page.evaluate(() => Reflect.deleteProperty(navigator, 'clipboard'));
  await copy.press('Space');
  await expect(
    page.getByText('Request copied. Send it to your workspace administrator.')
  ).toBeVisible();
  await expect(fallback).toHaveCount(0);
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(text);
  const setup = page.getByText('Setting up this installation?');
  await setup.click();
  const command = page.getByRole('button', { name: 'Copy command' });
  await expect(command).toBeVisible();
  expect(Math.abs((await y()) - initial)).toBeLessThan(3);
  await command.click();
  await expect(page.getByText('Command copied.')).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toMatch(/^pnpm admin:create /);
  await setup.press('Enter');
  await copy.click();
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe(text);
  await page.reload();
  await expect(copy).toBeVisible();
  await expect(page.getByText(/Request copied/)).toHaveCount(0);
  expect(requests).toEqual([]);
});

test('access request is single flight and remains usable without the illustration', async ({
  page,
  desk,
  context,
}) => {
  await context.clearCookies();
  await page.route('**/assets/assembly*.webp', (r) => r.abort());
  await page.goto(desk.origin + '/signin');
  const copy = page.getByRole('button', { name: 'Copy access request' });
  await expect(copy).toBeVisible();
  const image = page.locator('.welcome-art img');
  await expect(image).toHaveAttribute('src', '/repository.svg');
  expect(
    await image.evaluate(async (el) => {
      const item = el as HTMLImageElement;
      await item.decode();
      return item.naturalWidth;
    })
  ).toBeGreaterThan(0);
  const received: string[] = [];
  const hold = Promise.withResolvers<void>();
  await page.exposeFunction('recordCopy', async (value: string) => {
    received.push(value);
    await hold.promise;
  });
  await page.evaluate(() =>
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: Reflect.get(window, 'recordCopy') as (text: string) => Promise<void> },
    })
  );
  const pending = page.getByRole('button', { name: 'Copying...' });
  try {
    await copy.press('Enter');
    await expect(pending).toHaveAttribute('aria-busy', 'true');
    await pending.press('Enter');
    await expect.poll(() => received.length).toEqual(1);
  } finally {
    hold.resolve();
  }
  await expect(copy).toBeEnabled();
  await expect(page.getByText(/Request copied/)).toBeVisible();
  await page.emulateMedia({ forcedColors: 'active', reducedMotion: 'reduce' });
  await expect(image).toBeHidden();
  await expect(copy).toBeVisible();
  expect(received).toEqual(['Please send me a new one-time sign-in link for Panoptes.']);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test('the sign-in header preserves the Panoptes vector, spacing and name if the image fails', async ({
  page,
  desk,
  context,
}) => {
  await context.clearCookies();
  await page.goto(desk.origin + '/signin');
  const mark = page.getByRole('img', { name: 'Panoptes', exact: true });
  await expect(mark).toHaveAttribute('src', '/logo-panoptes.svg');
  await mark.evaluate((img: HTMLImageElement) => img.decode());
  for (const width of [320, 390, 680, 681, 717, 999, 1000, 1440]) {
    await page.setViewportSize({ width, height: 800 });
    const expected = width >= 1000 ? 160 : width >= 681 ? 144 : 128;
    await expect(mark).toHaveCSS('width', expected + 'px');
    const [w, h] = await mark.evaluate((el) => {
      const rect = el.getBoundingClientRect();
      return [rect.width, rect.height] as const;
    });
    expect(w / h).toBeCloseTo(4.375, 1);
    await expect(mark).toBeInViewport({ ratio: 1 });
  }
  await page.route('**/logo-panoptes.svg', (r) => r.abort());
  await page.reload();
  await expect(mark).toHaveAttribute('alt', 'Panoptes');
  await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible();
  await page.unroute('**/logo-panoptes.svg');
  await page.reload();
  await mark.evaluate((img: HTMLImageElement) => img.decode());
  await expect(mark).toBeVisible();
});

test('return to the start of sign-in after expiry below the fold', async ({ page, desk }) => {
  await page.setViewportSize({ width: 568, height: 320 });
  await page.goto(desk.origin + '/events');
  const area = page.getByRole('region', { name: 'Search events' });
  const source = area.getByLabel('Source', { exact: true });
  const search = area.getByRole('button', { name: 'Search', exact: true });
  await expect(search).toBeEnabled();
  await source.fill('fictional');
  await search.scrollIntoViewIfNeeded();
  await expect.poll(() => page.evaluate(() => scrollY)).toBeGreaterThan(50);
  await desk.owner`update sessions set expires_at=now()-interval '1 second'`;
  await search.click();
  await expect(page.getByRole('alert')).toContainText('Your session has ended');
  await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeInViewport();
  await expect(page.locator('.welcome-header img')).toBeInViewport();
  await expect.poll(() => page.evaluate(() => scrollY)).toBe(0);
  await expect(page.getByLabel('Email', { exact: true })).toBeVisible();
  await expect(page.getByRole('main')).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.getByLabel('Email', { exact: true })).toBeFocused();
  await page.reload();
  await expect(page.getByRole('alert')).toHaveCount(0);
  await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeInViewport();
});

test('sign out from a scrolled list and request access from the start of the page', async ({
  page,
  desk,
}) => {
  await desk.app`insert into events(ingest_key,at,source,actor_kind,action,outcome)
    select 'list-'||i, now()-i*interval '1 minute','sample','system','read','success'
    from generate_series(1,26) x(i)`;
  await page.goto(desk.origin + '/events');
  const next = page
    .getByRole('region', { name: 'Search events' })
    .getByRole('button', { name: 'Next page' });
  await expect(next).toBeEnabled();
  await next.scrollIntoViewIfNeeded();
  await expect.poll(() => page.evaluate(() => scrollY)).toBeGreaterThan(100);
  await page.getByRole('button', { name: /Account menu for/ }).click();
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeInViewport();
  await expect(page.locator('.welcome-header img')).toBeInViewport({ ratio: 1 });
  await expect(page.getByRole('alert')).toHaveCount(0);
  await expect(page.getByLabel('Email', { exact: true })).toBeVisible();
  await expect(page.getByRole('main')).toBeFocused();
  await expect.poll(() => page.evaluate(() => scrollY)).toBe(0);
  await page.keyboard.press('Tab');
  await expect(page.getByLabel('Email', { exact: true })).toBeFocused();
  await page.goto(desk.origin + '/events');
  await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible();
  await expect(page).toHaveURL(desk.origin + '/signin');
  await expect(page.getByRole('table', { name: 'Events', exact: true })).toHaveCount(0);
});

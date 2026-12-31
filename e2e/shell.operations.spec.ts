import { expect, test, waitForDestination } from './desk.js';
import { type Page } from '@playwright/test';
import { areaOf, areas, expectCurrent, items, openArea, openDirectory } from './screens.js';
import { issueAdminSigninLink } from '@panoptes/capabilities/bootstrap';
import { call, seedCase, demoDraft, pairFixture } from './investigator-fixture.js';

const button = (p: Page, name: string) => p.getByRole('button', { name, exact: true });
const heading = (p: Page, name: string) => p.getByRole('heading', { name, level: 1, exact: true });
const fits = async (p: Page) =>
  expect
    .poll(() => p.evaluate(() => document.documentElement.scrollWidth - window.innerWidth))
    .toBeLessThanOrEqual(1);
const openMenu = (page: Page) => openDirectory(page);
test('navigate every area and tab, find each page in the directory and return with browser history', async ({
  page,
  desk,
}) => {
  test.setTimeout(120000);
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.name));
  await page.goto(desk.origin);
  await expect(heading(page, 'Rundown')).toBeVisible();
  const wide = (page.viewportSize()?.width ?? 0) >= 768;
  if (wide)
    await expect(
      page.getByRole('navigation', { name: 'Main', exact: true }).getByRole('link')
    ).toHaveText(areas.map((area) => area.title));
  await openMenu(page);
  await expect(
    page
      .getByRole('listbox', { name: 'Quick actions and pages', exact: true })
      .locator('a[role="option"]')
  ).toHaveCount(items.length);
  await button(page, 'Close search').click();
  let current = 'Rundown';
  for (const item of [...items.slice(1), ...items.slice(0, 1)]) {
    const area = areaOf(item.title);
    const first = area.tabs[0];
    if (!first) throw new Error('An area has no tab');
    if (area.title !== current) {
      await openArea(page, area.title);
      await waitForDestination(heading(page, first.title));
      await expect(page).toHaveURL(desk.origin + '/' + first.name);
      current = area.title;
    }
    const tabs = page.getByRole('tablist', { name: area.title + ' views' });
    if (area.tabs.length > 1)
      await expect(tabs.getByRole('tab')).toHaveText(area.tabs.map((tab) => tab.title));
    else await expect(page.getByRole('tablist')).toHaveCount(0);
    if (item !== first) await tabs.getByRole('tab', { name: item.title, exact: true }).click();
    await waitForDestination(heading(page, item.title));
    await expect(heading(page, item.title)).toBeVisible();
    await expect(page).toHaveTitle(item.title + ' | Panoptes');
    await expect(page.getByRole('dialog')).toHaveCount(0);
    await expect(page).toHaveURL(desk.origin + '/' + item.name);
    await expectCurrent(page, item.title);
    await fits(page);
  }
  await page.goBack();
  await expect(heading(page, 'Jobs')).toBeVisible();
  await page.reload();
  await expect(heading(page, 'Jobs')).toBeVisible();
  await page.goForward();
  await expect(heading(page, 'Rundown')).toBeVisible();
  await page.goto(desk.origin + '/missing');
  await expect(heading(page, 'Page not found')).toBeVisible();
  await page.getByRole('link', { name: 'Return to the rundown' }).click();
  await expect(heading(page, 'Rundown')).toBeVisible();
  await page.goto(desk.origin + '/findings/wrong');
  await expect(heading(page, 'Page not found')).toBeVisible();
  if ((page.viewportSize()?.width ?? 0) > 520)
    await page.getByRole('link', { name: 'Panoptes', exact: true }).click();
  else await page.getByRole('link', { name: 'Return to the rundown' }).click();
  await expect(heading(page, 'Rundown')).toBeVisible();
  // Arrow keys, Home and End move between tabs. Enter opens the focused one and focus stays on it.
  const tabs = page.getByRole('tablist', { name: 'Rundown views' });
  const tab = (name: string) => tabs.getByRole('tab', { name, exact: true });
  await tab('Rundown').focus();
  await page.keyboard.press('ArrowRight');
  await expect(tab('My work')).toBeFocused();
  await page.keyboard.press('ArrowLeft');
  await page.keyboard.press('ArrowLeft');
  await expect(tab('Trends')).toBeFocused();
  await page.keyboard.press('Home');
  await expect(tab('Rundown')).toBeFocused();
  await page.keyboard.press('End');
  await page.keyboard.press('Enter');
  await expect(heading(page, 'Trends')).toBeVisible();
  await expect(page).toHaveURL(desk.origin + '/overview');
  await expect(tab('Trends')).toBeFocused();
  await expect(tab('Trends')).toHaveAttribute('aria-selected', 'true');
  await page.reload();
  await expect(heading(page, 'Trends')).toBeVisible();
  await expect(tab('Trends')).toHaveAttribute('aria-selected', 'true');
  await page.goBack();
  await expect(heading(page, 'Rundown')).toBeVisible();
  await page.getByRole('link', { name: 'Skip to content' }).focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('main')).toBeFocused();
  expect(errors).toEqual([]);
});

test('a tab reached with a key is whole inside its row', async ({ page, desk }) => {
  await page.goto(desk.origin + '/providers');
  await expect(heading(page, 'Integrations')).toBeVisible();
  const tabs = page.getByRole('tablist', { name: 'Settings views' });
  const tab = (name: string) => tabs.getByRole('tab', { name, exact: true });
  // On a phone the five Settings tabs are wider than the row. A browser leaves a partly visible
  // element where it is on focus, so the row itself must bring the focused tab into view.
  const whole = async (name: string) => {
    await expect(tab(name)).toBeFocused();
    await expect
      .poll(async () => {
        const [row, box] = await Promise.all([tabs.boundingBox(), tab(name).boundingBox()]);
        if (!row || !box) return 'no box';
        return box.x >= row.x - 0.5 && box.x + box.width <= row.x + row.width + 0.5
          ? 'inside'
          : 'cut';
      })
      .toBe('inside');
  };
  const top = () => page.evaluate(() => window.scrollY);
  await tab('Integrations').focus();
  await page.keyboard.press('End');
  await whole('Jobs');
  await page.keyboard.press('Home');
  await whole('Integrations');
  await page.keyboard.press('ArrowLeft');
  await whole('Jobs');
  await page.keyboard.press('ArrowRight');
  await whole('Integrations');
  expect(await top()).toBe(0);
});

test('filter, recover from zero results, use keyboard shortcuts and manage a connected profile', async ({
  page,
  desk,
}) => {
  const { actor, revision } = await pairFixture(desk.app, desk.accountId, new Date());
  await call(desk.app, actor, 'sync', { state: 'online' });
  await seedCase(desk.app);
  await demoDraft(desk.app, actor, revision);
  await page.goto(desk.origin);
  await expect(heading(page, 'Rundown')).toBeVisible();
  await openMenu(page);
  const filter = page.getByLabel('Filter pages');
  await filter.fill('there is no such screen');
  await expect(page.getByText(/No matching pages/)).toBeVisible();
  await filter.press('Enter');
  await expect(filter).toBeFocused();
  await filter.fill('ChatGPT');
  const result = page.getByRole('dialog').getByRole('option', { name: 'Investigations' });
  await expect(result).toHaveAttribute('aria-selected', 'true');
  await filter.press('ArrowDown');
  await expect(filter).toBeFocused();
  await expect(result).toHaveAttribute('aria-selected', 'true');
  await filter.press('ArrowUp');
  await expect(filter).toBeFocused();
  await expect(result).toHaveAttribute('aria-selected', 'true');
  await button(page, 'Close search').click();
  await page.keyboard.press('Control+k');
  await expect(filter).toHaveValue('');
  await filter.press('Escape');
  await page.keyboard.press('Meta+k');
  await filter.fill('codex');
  await filter.press('Enter');
  await expect(heading(page, 'Investigations')).toBeVisible();
  await expect(button(page, 'Usage settings')).toBeVisible();
  await page.getByRole('button', { name: /^Account menu for / }).click();
  await button(page, 'Close').click();
  await page.getByRole('button', { name: /^Account menu for / }).click();
  await page.getByRole('link', { name: 'My draft usage' }).click();
  await expect(button(page, 'Hide settings')).toBeVisible();
  await expect(page.getByLabel('Draft attempts per 24 hours')).toBeVisible();
  await fits(page);
});

test('show offline, retry session, signal sign-out to other tabs and explain first use', async ({
  page,
  desk,
  context,
}) => {
  const key = '**/api/v1/session';
  await page.route(
    key,
    (route) => route.fulfill({ status: 503, json: { error: { code: 'internal' } } }),
    { times: 1 }
  );
  await page.goto(desk.origin + '/work');
  await expect(heading(page, 'Unable to reach this workspace')).toBeVisible();
  await button(page, 'Retry').click();
  await expect(heading(page, 'My work')).toBeVisible();
  const other = await context.newPage();
  await other.goto(desk.origin + '/people');
  await expect(heading(other, 'Team access')).toBeVisible();
  await page.route(
    key,
    (route) =>
      route.request().method() === 'DELETE'
        ? route.fulfill({ status: 503, json: { error: { code: 'internal' } } })
        : route.continue(),
    { times: 1 }
  );
  await page.getByRole('button', { name: /^Account menu for / }).click();
  await button(page, 'Sign out').click();
  await expect(page.getByText(/Sign out failed/)).toBeVisible();
  await button(page, 'Sign out').click();
  await expect(heading(page, 'Sign in')).toBeVisible();
  await expect(heading(other, 'Sign in')).toBeVisible();
  await other.close();
  await page.getByText('Setting up this installation?').click();
  await expect(page.getByText(/pnpm admin:create/)).toBeVisible();
  await fits(page);
  await page.reload();
  await expect(heading(page, 'Sign in')).toBeVisible();
  await expect(page).toHaveTitle('Sign in | Panoptes');
  await page.goto(desk.origin + '/signin?token=invalid');
  await expect(page.getByText(/sign-in link did not work/)).toBeVisible();
  await expect(page).toHaveURL(desk.origin + '/signin');
});

test('show a new sign-in prompt after expiry and clear stale data when changing local operators', async ({
  page,
  desk,
  context,
}) => {
  await page.goto(desk.origin + '/work');
  await expect(heading(page, 'My work')).toBeVisible();
  const second = await issueAdminSigninLink(desk.app, () => new Date(), {
    email: 'other@example.test',
    display_name: 'Other operator',
  });
  const other = await context.newPage();
  // Only a synthetic fixture. Never print the link or the session.
  await other.goto(desk.origin + '/signin?token=' + second.signin_token);
  await expect(heading(other, 'Rundown')).toBeVisible();
  await expect(heading(page, 'Rundown')).toBeVisible();
  await page.getByRole('button', { name: /^Account menu for / }).click();
  await expect(page.getByRole('dialog').getByText('Other operator', { exact: true })).toBeVisible();
  await button(page, 'Close').click();
  await desk.owner`update sessions set expires_at=now()-interval '1 second'`;
  await button(page, 'Refresh').click();
  await expect(page.getByText(/Your session has ended/)).toBeVisible();
  await expect(heading(page, 'Sign in')).toBeVisible();
  await other.close();
});

test('a failed page bundle offers reload and navigation recovers', async ({ page, desk }) => {
  // The module loader can recover from a failed preload by fetching the
  // script again. Keep this page unavailable until the operator retries.
  const script = '**/assets/jobs-*.js';
  await page.route(script, (route) => route.abort());
  await page.goto(desk.origin + '/jobs');
  await expect(heading(page, 'This view could not load')).toBeVisible();
  await page.unroute(script);
  await button(page, 'Reload page').click();
  await expect(heading(page, 'Jobs')).toBeVisible();
});

test('a failed page stylesheet offers a working reload', async ({ page, desk }) => {
  const css = '**/assets/jobs-*.css';
  await page.route(css, (route) => route.abort());
  await page.goto(desk.origin + '/jobs');
  await expect(heading(page, 'This view could not load')).toBeVisible();
  await page.unroute(css);
  await button(page, 'Reload page').press('Enter');
  await expect(heading(page, 'Jobs')).toBeVisible();
  await expect(page.getByRole('group', { name: 'Show jobs in state' })).toBeVisible();
});

test('the inbox badge works independently of the inbox view and survives a failed page load', async ({
  page,
  desk,
}) => {
  let requested = false;
  const script = '**/assets/inbox-*.js';
  await page.route(script, (route) => {
    requested = true;
    return route.abort();
  });
  await page.route('**/capabilities/notifications.count', (route) =>
    route.fulfill({ json: { result: { unread: 7 } } })
  );
  await page.goto(desk.origin);
  await expect(heading(page, 'Rundown')).toBeVisible();
  const badge = page.getByRole('banner').getByRole('link', { name: 'Inbox, 7 unread' });
  await expect(badge).toBeVisible();
  expect(requested).toBe(false);
  await badge.click();
  await expect(heading(page, 'This view could not load')).toBeVisible();
  expect(requested).toBe(true);
  await expect(badge).toHaveAttribute('aria-current', 'page');
  await page.unroute(script);
  await button(page, 'Reload page').click();
  await expect(heading(page, 'Inbox')).toBeVisible();
  await expect(badge).toBeVisible();
  await expect(page).toHaveURL(desk.origin + '/inbox');
});

test('the sidebar moves when a person collapses it and never because the window changed size', async ({
  page,
  desk,
}) => {
  await page.setViewportSize({ width: 1100, height: 800 });
  await page.goto(desk.origin + '/overview');
  await expect(heading(page, 'Trends')).toBeVisible();
  const shell = page.locator('.desk-shell');
  const side = page.getByRole('complementary').filter({ has: page.getByRole('navigation') });
  const moving = () => side.evaluate((el) => el.getAnimations().length);
  const trackTransitions = () =>
    side.evaluate((el) => {
      const tracked = el as HTMLElement & { __widthTransitions?: number };
      tracked.__widthTransitions = 0;
      el.addEventListener('transitionrun', (event) => {
        if (
          event.target === el &&
          event instanceof TransitionEvent &&
          event.propertyName === 'width'
        ) {
          tracked.__widthTransitions = (tracked.__widthTransitions ?? 0) + 1;
        }
      });
    });
  const transitions = () =>
    side.evaluate(
      (el) => (el as HTMLElement & { __widthTransitions?: number }).__widthTransitions ?? 0
    );
  const width = async () => (await side.boundingBox())?.width;
  // The person's own toggle eases the sidebar, and the choice is what the frame records.
  // Count transitionrun events rather than sampling getAnimations() mid-flight, because a 220 ms
  // transition can already finish between click() and the next evaluate() on a busy CI runner.
  await trackTransitions();
  await expect(shell).toHaveAttribute('data-sidebar', 'full');
  await button(page, 'Collapse sidebar').click();
  await expect(shell).toHaveAttribute('data-sidebar', 'compact');
  await expect.poll(transitions).toBe(1);
  await expect.poll(width).toBe(56);
  await expect.poll(moving).toBe(0);
  await expect(side).not.toHaveAttribute('data-easing');
  await button(page, 'Expand sidebar').click();
  await expect(shell).toHaveAttribute('data-sidebar', 'full');
  await expect.poll(transitions).toBe(2);
  await expect.poll(width).toBe(240);
  await expect.poll(moving).toBe(0);
  await expect(side).not.toHaveAttribute('data-easing');
  // From here the page never hears that its width changed, as in the moment between a resize and
  // the next script. The frame must already fit: a page measured or read in that moment would
  // otherwise jump when the script catches up.
  await page.addInitScript(() => {
    const real = window.matchMedia.bind(window);
    window.matchMedia = (query: string) => {
      const list = real(query);
      list.addEventListener = () => {};
      return list;
    };
  });
  await page.reload();
  await expect(heading(page, 'Trends')).toBeVisible();
  await trackTransitions();
  for (const [size, rail] of [
    [900, 56],
    [1100, 240],
    [1023, 56],
    [1024, 240],
    [768, 56],
  ] as const) {
    await page.setViewportSize({ width: size, height: 800 });
    expect(await width(), 'sidebar width at ' + size).toBe(rail);
    expect(await moving(), 'animations after resizing to ' + size).toBe(0);
    expect(await transitions(), 'transitions after resizing to ' + size).toBe(0);
    await expect(side.getByRole('link', { name: 'Rundown', exact: true })).toBeVisible();
  }
  await page.setViewportSize({ width: 767, height: 800 });
  await expect(side).toBeHidden();
  await fits(page);
});

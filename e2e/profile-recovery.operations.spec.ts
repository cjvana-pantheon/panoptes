import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import type { BrowserContext, Locator, Page } from '@playwright/test';
import { issueAdminSigninLink } from '@panoptes/capabilities/bootstrap';
import { emptyPlan, planAction, planStatus, type PlanProblem } from '@panoptes/core/chatgpt';
import type { Sql } from '@panoptes/db';
import { startServer } from '../apps/api/src/server.js';
import { exampleProvider } from '../apps/api/src/plan/__tests__/provider.js';
import { test, expect } from './desk.js';
import { call, demoDraft, human, pairFixture, seedCase } from './investigator-fixture.js';

const usage = (page: Page) => page.getByRole('region', { name: 'My draft usage' });
const button = (root: Page | Locator, name: string) =>
  root.getByRole('button', { name, exact: true });
const attempts = (page: Page) => page.getByLabel('Draft attempts per 24 hours');
const reserve = (page: Page) => page.getByLabel('Keep available (%)');
const settings = 'https://chatgpt.com/settings/usage';

async function teammate(db: Sql) {
  const [row] = await db<{ id: string }[]>`insert into accounts(email,role,display_name)
    values('teammate@example.test','member','Teammate') returning id`;
  if (!row) throw new Error('Expected the second fixture account');
  return row.id;
}

test('review a teammate’s drafts without connecting a personal plan and recover an emptied page', async ({
  desk,
  page,
}) => {
  const staff = await teammate(desk.app);
  const start = Date.now() - 60_000;
  const { actor, revision } = await pairFixture(desk.app, staff, new Date(start), {
    attempt_limit: 30,
  });
  const drafts = [];
  for (let i = 0; i < 26; i++) {
    const time = new Date(start + i * 1000);
    const id = await seedCase(desk.app, 'Release ' + i, time);
    drafts.push({ id, run: await demoDraft(desk.app, actor, revision, time) });
  }
  const oldest = drafts[0],
    latest = drafts.at(-1);
  if (!oldest || !latest) throw new Error('Expected both pages of draft fixtures');
  await page.goto(desk.origin + '/investigations');
  await expect(usage(page)).toContainText('No computer paired');
  const waiting = page.getByLabel('Awaiting decision only');
  await waiting.check();
  await button(page, 'Older runs').click();
  const card = page.getByRole('article');
  await expect(card).toHaveCount(1);
  await expect(card).toContainText('Release 0');
  await page.reload();
  await expect(waiting).toBeChecked();
  await expect(page.getByText('Page 2', { exact: true })).toBeVisible();
  await call(desk.app, human(staff), 'review', { id: oldest.run.id, decision: 'dismissed' });
  await button(page, 'Refresh').click();
  await expect(page.getByText(/No more runs on this page/)).toBeVisible();
  await expect(button(page, 'Older runs')).toBeDisabled();
  await button(page, 'Newer runs').press('Enter');
  await expect(page.getByRole('heading', { name: 'Recent cases' })).toBeFocused();
  await expect(waiting).toBeChecked();
  await expect(card).toHaveCount(25);

  // A reviewer can see the shared draft but does not inherit the runner's allowance.
  const latestCard = page.getByRole('article', { name: 'Release 25', exact: true });
  const details = latestCard.locator('summary').filter({ hasText: 'Evidence (' });
  await details.press('Enter');
  const table = latestCard.getByRole('table', { name: 'Evidence rows' });
  await expect(table.getByRole('row')).toHaveCount(3);
  const frame = table.locator('..');
  const overflow = await frame.evaluate((el) => el.scrollWidth > el.clientWidth + 1);
  if (overflow) {
    await expect(frame).toHaveAccessibleName('Evidence rows horizontal scroll');
    await frame.press('ArrowRight');
    await expect.poll(() => frame.evaluate((el) => el.scrollLeft)).toBeGreaterThan(0);
  } else {
    await expect(frame).not.toHaveAttribute('tabindex', '0');
  }
  await details.press('Space');
  await expect(table).toHaveCount(0);
  await button(latestCard, 'Record verdict').click();
  await expect(page.getByText('Verdict and note recorded. The case remains open.')).toBeFocused();
  expect(await desk.app`select author_id from case_notes where case_id=${latest.id}`).toEqual([
    { author_id: desk.accountId },
  ]);

  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.reload();
  await expect(usage(page)).toContainText('No computer paired');
  const next = page.getByRole('article', { name: 'Release 24', exact: true });
  await button(next, 'Dismiss draft').click();
  await expect(page.getByText('Draft dismissed. The case is unchanged.')).toBeVisible();
  await waiting.uncheck();
  await expect(next).toContainText('Dismissed');
  await expect(latestCard).toContainText('Accepted');
  await expect(call(desk.app, human(desk.accountId), 'limits', {})).resolves.toMatchObject({
    attempts: 0,
    linked: false,
  });
  await expect(call(desk.app, human(staff), 'limits', {})).resolves.toMatchObject({
    attempts: 26,
    linked: true,
  });
});

test('reconcile competing limit edits without changing another operator’s settings', async ({
  page,
  desk,
  context,
}) => {
  const staff = await teammate(desk.app);
  await call(desk.app, human(staff), 'configure', {
    revision: 0,
    attempt_limit: 19,
    reserve_percent: 60,
    enabled: false,
  });
  const second = await context.newPage();
  try {
    await Promise.all([page, second].map((tab) => tab.goto(desk.origin + '/investigations')));
    await attempts(second).fill('9');
    await attempts(page).fill('100');
    await reserve(page).fill('95');
    await button(page, 'Save limits').click();
    await expect(usage(page)).toContainText('Your usage limits were saved.');
    await button(second, 'Save limits').click();
    await expect(usage(second).getByRole('alert')).toContainText('changed while you were working');
    await expect(attempts(second)).toHaveValue('9');
    await button(second, 'Check connection').click();
    await expect(attempts(second)).toHaveValue('100');
    await expect(reserve(second)).toHaveValue('95');
    await expect(usage(second).getByRole('alert')).toHaveCount(0);
    await attempts(second).fill('1');
    await reserve(second).fill('0');
    await button(second, 'Save limits').click();
    await expect(usage(second)).toContainText('Your usage limits were saved.');
    await page.reload();
    await expect(attempts(page)).toHaveValue('1');
    await expect(reserve(page)).toHaveValue('0');
    await expect(call(desk.app, human(staff), 'limits', {})).resolves.toMatchObject({
      attempt_limit: 19,
      reserve_percent: 60,
      revision: 1,
    });
  } finally {
    await second.close();
  }
});

test('select the local instructions and recover an offline or expired paired computer', async ({
  page,
  desk,
  context,
}) => {
  const unexpected = await localOnly(context, desk.origin);
  const staleTime = new Date(Date.now() - 10 * 60_000);
  const { actor } = await pairFixture(desk.app, desk.accountId, staleTime, { enabled: false });
  await call(desk.app, actor, 'sync', { state: 'online' }, staleTime);
  await page.goto(desk.origin + '/investigations');
  const panel = usage(page);
  await expect(panel).toContainText('Offline');
  await expect(button(panel, 'Enable drafts')).toBeDisabled();
  await expect(panel.getByRole('link', { name: 'Manage usage', exact: true })).toHaveCount(0);
  expect(unexpected).toEqual([]);
  const reconnect = panel.getByText('Reconnect or move to another computer');
  await reconnect.press('Enter');
  for (const option of ['--connect', '--watch']) {
    const command = panel.locator('code').filter({ hasText: option });
    await command.click();
    await expect
      .poll(() => page.evaluate(() => window.getSelection()?.toString().trim()))
      .toBe(
        'PANOPTES_INVESTIGATOR_ORIGIN=' +
          desk.origin +
          ' pnpm investigator ' +
          option +
          ' --provider openrouter'
      );
  }
  await call(desk.app, actor, 'sync', { state: 'online' });
  await button(panel, 'Check connection').click();
  await expect(button(panel, 'Enable drafts')).toBeEnabled();
  await desk.owner`update api_tokens set expires_at=now()-interval '1 second' where owner_account_id=${desk.accountId}`;
  await button(panel, 'Check connection').click();
  await expect(panel).toContainText('No computer paired');
  await expect(button(panel, 'Enable drafts')).toHaveCount(0);
  await expect(panel.locator('code').filter({ hasText: '--watch' })).toHaveCount(0);
  const replacement = await pairFixture(desk.app, desk.accountId, new Date(), {
    enabled: false,
    revision: 1,
  });
  await call(desk.app, replacement.actor, 'sync', { state: 'online' });
  await button(panel, 'Check connection').click();
  await expect(button(panel, 'Enable drafts')).toBeEnabled();
  await expect(panel).toContainText('Drafts paused');
});

// Intercept at context level, including the very first navigation of a popup.
async function localOnly(context: BrowserContext, origin: string) {
  const unexpected: string[] = [];
  await context.route('**/*', (route) => {
    const url = new URL(route.request().url());
    if (url.origin === origin) return route.continue();
    if (url.href === settings)
      return route.fulfill({
        contentType: 'text/html',
        body: '<title>Local usage fixture</title>',
      });
    unexpected.push('Unexpected destination');
    return route.abort();
  });
  return unexpected;
}

async function openUsage(page: Page, root: Locator) {
  const link = root.getByRole('link', { name: 'Manage usage', exact: true });
  await expect(link).toHaveAttribute('href', settings);
  await expect(link).toHaveAttribute('rel', 'noopener noreferrer');
  await expect(link).toHaveAttribute('referrerpolicy', 'no-referrer');
  const opened = page.context().waitForEvent('page');
  await link.press('Enter');
  const popup = await opened;
  try {
    await expect(popup).toHaveTitle('Local usage fixture');
    expect(await popup.evaluate(() => document.referrer === '' && window.opener === null)).toBe(
      true
    );
  } finally {
    await popup.close();
  }
}

test('keep managed sign-in focus, recover the welcome dialog and open personal usage links', async ({
  page,
  context,
  runJourney,
}) => {
  await runJourney(async (db) => {
    const fixture = exampleProvider();
    const directory = await mkdtemp(join(tmpdir(), 'desk-review-profile-'));
    try {
      const server = await startServer({
        db,
        port: 0,
        hostname: '127.0.0.1',
        planDirectory: directory,
        planMode: 'browser',
        planTransport: fixture.transport,
        siteDir: resolve('apps/site/dist'),
        log: () => {},
      });
      try {
        const origin = 'http://127.0.0.1:' + server.port;
        const unexpected = await localOnly(context, origin);
        const account = await issueAdminSigninLink(db, () => new Date(), {
          email: 'reviewer@example.test',
          display_name: 'Reviewer',
        });
        const session = await page.request.post(origin + '/api/v1/session', {
          headers: { origin },
          data: { signin_token: account.signin_token },
        });
        expect(session.ok()).toBe(true);
        await page.goto(origin + '/investigations');
        const panel = usage(page);
        const start = button(panel, 'Sign in with ChatGPT');
        await expect(start).toBeEnabled();
        await start.press('Enter');
        const login = page.getByRole('dialog', { name: 'Sign in with ChatGPT' });
        const open = login.getByRole('link', { name: 'Open ChatGPT' });
        await expect(open).toBeFocused();
        await page.keyboard.press('Tab');
        await expect(button(login, 'Cancel sign-in')).toBeFocused();
        await page.keyboard.press('Shift+Tab');
        await expect(open).toBeFocused();
        await page.mouse.click(2, 2);
        await expect(login).toBeVisible();
        fixture.setup.approve();
        const welcome = page.getByRole('dialog', { name: 'Your ChatGPT plan is connected' });
        await expect(welcome).toBeVisible({ timeout: 10_000 });
        await openUsage(page, welcome);
        await expect(welcome).toBeVisible();
        // A failed dismissal must leave the welcome guidance actionable.
        await page.route(
          '**/api/v1/chatgpt',
          (route) => {
            expect(planAction.parse(route.request().postDataJSON()).action).toBe('dismiss');
            return route.fulfill({ status: 503, json: { error: { code: 'internal' } } });
          },
          { times: 1 }
        );
        await button(welcome, 'Review limits').click();
        await expect(welcome.getByRole('alert')).toContainText(
          'could not check personal draft sign-in'
        );
        await page.keyboard.press('Escape');
        await expect(welcome).toHaveCount(0);
        await expect(attempts(page)).toBeFocused();
        await expect(panel).toContainText('Drafts paused');
        await button(panel, 'Hide settings').click();
        await openUsage(page, panel);
        await expect(button(panel, 'Usage settings')).toBeVisible();
        await page.reload();
        await expect(panel).toContainText('ChatGPT plan connected');
        await expect(welcome).toHaveCount(0);
        expect(fixture.setup.attempts).toBe(0);
        expect(unexpected).toEqual([]);
      } finally {
        await server.stop(1000);
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});

test('explain personal profile problems and recover without enabling drafts', async ({
  page,
  desk,
}) => {
  const messages = [
    ['expired_grant', 'Draft access expired or was revoked'],
    ['renew', 'sign-in needs to be renewed'],
    ['session', 'workspace session changed'],
    ['permission', 'Check plan access'],
    ['region', 'workspace or region'],
    ['storage', 'check local storage'],
    ['invalid', 'could not verify the sign-in'],
    ['busy', 'Another change is in progress'],
    ['validation', 'No draft was accepted'],
    ['unavailable', 'Codex is unavailable'],
  ] as const;
  let problem: PlanProblem | null = null;
  await page.route('**/api/v1/chatgpt', (route) => {
    expect(planAction.parse(route.request().postDataJSON()).action).toBe('status');
    return route.fulfill({ json: planStatus.parse({ ...emptyPlan, available: true, problem }) });
  });
  await page.goto(desk.origin + '/investigations');
  const panel = usage(page);
  await expect(button(panel, 'Sign in with ChatGPT')).toBeEnabled();
  for (const [code, message] of messages) {
    problem = code;
    await button(panel, 'Check connection').click();
    await expect(panel.getByRole('alert')).toContainText(message);
    await expect(button(panel, 'Hide settings')).toHaveCount(0);
  }
  problem = null;
  await button(panel, 'Check connection').click();
  await expect(panel.getByRole('alert')).toHaveCount(0);
  await expect(button(panel, 'Hide settings')).toBeVisible();
  await expect(button(panel, 'Enable drafts')).toHaveCount(0);
});

test('activate every handbook reference locally and inspect chart days in reverse', async ({
  page,
  context,
}) => {
  await context.setOffline(true);
  const attempted: string[] = [];
  page.on('request', (request) => {
    if (/^https?:/.test(request.url())) attempted.push('Unexpected network request');
  });
  // Observe the actual chosen link without sending the browser to any reference site.
  await page.addInitScript(() => {
    document.addEventListener('click', (event) => {
      const link =
        event.target instanceof Element ? event.target.closest('a[href^="https://"]') : null;
      if (link) {
        event.preventDefault();
        link.setAttribute('data-followed', 'true');
      }
    });
  });
  for (const guide of ['brand', 'design']) {
    const file = resolve('dist', guide + '.html');
    if (!existsSync(file)) execFileSync(process.execPath, ['scripts/brand.mjs']);
    const url = pathToFileURL(file).href;
    const text = readFileSync('docs/' + guide.toUpperCase() + '_GUIDE.md', 'utf8');
    const destinations = Array.from(
      text.matchAll(/\]\((https:\/\/[^)]+)\)/g),
      (match) => match[1] ?? ''
    );
    await page.goto(url);
    await expect(page.locator('meta[name=referrer]')).toHaveAttribute('content', 'no-referrer');
    const references = page.locator('a[href^="https://"]');
    await expect(references).toHaveCount(destinations.length);
    expect(destinations.length).toBeGreaterThan(0);
    for (const [i, href] of destinations.entries()) {
      const link = references.nth(i);
      await expect(link).toHaveAttribute('href', href);
      await expect(link).toHaveAccessibleName(/\S/);
      await link.press('Enter');
      await expect(link).toHaveAttribute('data-followed', 'true');
    }
    await expect(page).toHaveURL(url);
    const index = page.getByRole('navigation', { name: 'All pages' });
    const destination = guide === 'brand' ? 'contrast' : 'charts';
    await page
      .getByRole('navigation', { name: 'Chapters' })
      .getByRole('link', { name: 'Contents' })
      .press('Enter');
    const entry = index.locator('a[href="#' + destination + '"]');
    await entry.press('Enter');
    await expect(page).toHaveURL(url + '#' + destination);
    await page.reload();
    await expect(page.locator('#' + destination)).toBeInViewport();
    if (guide === 'design') {
      const slider = page.getByRole('slider', { name: 'Inspect example day' });
      await slider.press('End');
      for (let i = 5; i >= 0; i--) {
        await slider.press('ArrowLeft');
        await expect(slider).toHaveValue(String(i));
        await expect(slider).toHaveAttribute(
          'aria-valuetext',
          await page.locator('#daily-value').innerText()
        );
      }
      await slider.press('ArrowLeft');
      await expect(slider).toHaveValue('0');
    }
    await page.locator('#' + destination + ' .to-index').click();
    await expect(page).toHaveURL(url + '#contents');
    await page.goBack();
    await expect(page).toHaveURL(url + '#' + destination);
    // CI also builds the portable handbooks. A local source-only run can
    // exercise the regular guide without first producing both PDF editions.
    const portable = resolve('dist', 'identity', guide + '.html');
    if (existsSync(portable)) {
      await test.step('Navigate the packaged ' + guide + ' guide offline', async () => {
        const pages = await index.getByRole('link').allTextContents();
        const offline = pathToFileURL(portable).href;
        await page.goto(offline);
        await page.getByRole('link', { name: 'Skip to contents' }).press('Enter');
        await expect(index.getByRole('link')).toHaveText(pages);
        await entry.press('Enter');
        await expect(page).toHaveURL(offline + '#' + destination);
        await expect(page.locator('#' + destination)).toBeInViewport();
      });
    }
  }
  expect(attempted).toEqual([]);
});

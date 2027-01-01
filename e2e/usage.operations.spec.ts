import type { Page } from '@playwright/test';
import { z } from 'zod';
import { usageSignal } from '../packages/analytics/src/usage.js';
import { test, expect } from './desk.js';

const settings = '**/api/v1/usage';
const event = '**/api/v1/usage/event';
const account = (page: Page) => page.getByRole('button', { name: /^Account menu for / });
const sharing = (page: Page) => page.getByRole('dialog', { name: 'Usage sharing' });
const disclosure = (page: Page) => page.getByRole('button', { name: 'Usage sharing', exact: true });
const close = (page: Page) => sharing(page).getByRole('button', { name: 'Close' });
const title = (page: Page, name: string) =>
  page.getByRole('heading', { name, level: 1, exact: true });
const envelope = z.strictObject({
  revision: z.string(),
  policy: z.literal(1),
  signal: usageSignal,
});

// The local desk has no configured destination. Intercept only these two local
// requests to exercise the signed-in client without a collector or a real key.
async function receiver(page: Page) {
  let checks = 0;
  const events: z.infer<typeof envelope>[] = [];
  const outcomes: number[] = [];
  await page.route(settings, (route) =>
    route.fulfill({ json: { available: true, policy: 1, revision: 'fixture-' + ++checks } })
  );
  await page.route(event, (route) => {
    const body: unknown = route.request().postDataJSON();
    events.push(envelope.parse(body));
    return route.fulfill({ status: outcomes.shift() ?? 204 });
  });
  return {
    checks: () => checks,
    events,
    outcomes,
    views: () =>
      events.flatMap(({ signal }) =>
        signal.event === 'security_page_viewed' ? [signal.screen] : []
      ),
  };
}

async function open(page: Page) {
  await account(page).click();
  await disclosure(page).click();
  await expect(sharing(page)).toBeVisible();
}

test('open usage sharing from the account menu and dismiss it by keyboard, pointer and backdrop', async ({
  page,
  desk,
}) => {
  await page.goto(desk.origin);
  await expect(title(page, 'Rundown')).toBeVisible();
  await account(page).focus();
  await page.keyboard.press('Enter');
  const plan = page.getByRole('link', { name: 'My draft usage' });
  await expect(plan).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.getByRole('button', { name: 'Account security', exact: true })).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(disclosure(page)).toBeFocused();
  await page.keyboard.press('Enter');
  const panel = sharing(page);
  await expect(panel.getByRole('status')).toContainText('Browser sharing is off');
  await expect(panel.getByRole('status')).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(close(page)).toBeFocused();
  await expect(panel.getByRole('button', { name: 'Retry' })).toHaveCount(0);
  await expect(panel).toContainText('PostHog in the US');
  await expect(panel).toContainText('The API skips request metrics');
  await expect(panel).toContainText('There is no session replay');
  await expect(panel).toContainText('Background jobs and queue counts');
  expect(await panel.evaluate((d) => d.scrollWidth - d.clientWidth)).toBeLessThanOrEqual(1);
  await panel.getByText('Service metrics').scrollIntoViewIfNeeded();
  await page.keyboard.press('Escape');
  await expect(account(page)).toBeFocused();
  await open(page);
  await expect(panel.getByRole('status')).toBeFocused();
  await expect(panel.getByRole('status')).toBeInViewport();
  await close(page).click();
  await expect(account(page)).toBeFocused();
  await open(page);
  await page.mouse.click(4, 4);
  await expect(panel).toHaveCount(0);
  await expect(account(page)).toBeFocused();
});

test('record only committed screen categories and validated task outcomes after settings resolve', async ({
  page,
  desk,
}) => {
  const capture = await receiver(page);
  const release = Promise.withResolvers<void>();
  await page.route(
    settings,
    async (route) => {
      await release.promise;
      await route.fallback();
    },
    { times: 1 }
  );
  await page.goto(desk.origin + '/reports');
  const refresh = page.getByRole('button', { name: 'Refresh', exact: true });
  await expect(refresh).toBeEnabled();
  await open(page);
  await expect(sharing(page).getByRole('status')).toContainText('Checking browser sharing');
  expect(capture.events).toEqual([]);
  await expect(sharing(page).getByRole('status')).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(close(page)).toBeFocused();
  release.resolve();
  await expect(sharing(page).getByRole('status')).toContainText('Browser sharing is on');
  await expect(close(page)).toBeFocused();
  const width = page.viewportSize()?.width ?? 0;
  await expect
    .poll(() => capture.events)
    .toEqual([
      {
        revision: 'fixture-1',
        policy: 1,
        signal: {
          event: 'security_page_viewed',
          screen: 'reports',
          layout: width < 640 ? 'phone' : width < 1024 ? 'tablet' : 'desktop',
        },
      },
    ]);
  await close(page).click();
  await refresh.click();
  await expect
    .poll(() => capture.events.at(-1)?.signal)
    .toMatchObject({ event: 'security_task_succeeded', task: 'load_report' });
  await page.route(
    '**/api/v1/capabilities/reports.posture',
    (r) =>
      r.fulfill({ status: 503, json: { error: { code: 'internal', message: 'fixture detail' } } }),
    { times: 1 }
  );
  await refresh.click();
  await expect
    .poll(() => capture.events.at(-1)?.signal)
    .toMatchObject({ event: 'security_task_failed', task: 'load_report', reason: 'unavailable' });
  await page.getByRole('button', { name: 'Retry', exact: true }).click();
  await expect(refresh).toBeEnabled();
  await page.keyboard.press('Control+k');
  const filter = page.getByLabel('Filter pages');
  await filter.fill('Cases');
  await filter.press('Enter');
  await expect(title(page, 'Cases')).toBeVisible();
  await expect.poll(capture.views).toEqual(['reports', 'cases']);
  await page.goBack();
  await expect.poll(capture.views).toEqual(['reports', 'cases', 'reports']);
  expect(capture.checks()).toBe(1);
  await page.reload();
  await expect.poll(capture.views).toEqual(['reports', 'cases', 'reports', 'reports']);
  expect(capture.checks()).toBe(2);
  expect(capture.events.at(-1)?.revision).toBe('fixture-2');
});

test('recover manually from a failed check, a changed destination and a rate limit without replay', async ({
  page,
  desk,
}) => {
  const capture = await receiver(page);
  capture.outcomes.push(409, 429);
  await page.route(settings, (route) => route.fulfill({ status: 503 }), { times: 1 });
  await page.goto(desk.origin);
  await expect(title(page, 'Rundown')).toBeVisible();
  await open(page);
  const status = sharing(page).getByRole('status');
  const retry = sharing(page).getByRole('button', { name: 'Retry' });
  await expect(status).toContainText('could not confirm');
  expect(capture.events).toEqual([]);
  await retry.focus();
  await retry.press('Enter');
  await expect(status).toContainText('settings changed');
  await expect(status).toBeFocused();
  await retry.click();
  await expect(status).toContainText('Browser sharing is on');
  await expect(status).toBeFocused();
  await expect(retry).toHaveCount(0);
  expect(capture.views()).toEqual(['rundown']);
  await close(page).click();
  await page.keyboard.press('Control+k');
  await page.getByLabel('Filter pages').fill('Cases');
  await page.keyboard.press('Enter');
  await expect(title(page, 'Cases')).toBeVisible();
  await open(page);
  await expect(status).toContainText('Wait a minute');
  await retry.click();
  await expect(status).toContainText('Browser sharing is on');
  expect(capture.checks()).toBe(3);
  expect(capture.views()).toEqual(['rundown', 'cases']);
});

test('respect privacy signals at sign-in and on a running page', async ({ page, desk }) => {
  const capture = await receiver(page);
  await page.addInitScript(() =>
    Object.defineProperty(navigator, 'globalPrivacyControl', { configurable: true, value: true })
  );
  await page.goto(desk.origin);
  await expect(title(page, 'Rundown')).toBeVisible();
  await open(page);
  const status = sharing(page).getByRole('status');
  await expect(status).toContainText('Browser privacy signal detected');
  await expect(sharing(page).getByRole('button', { name: 'Retry' })).toHaveCount(0);
  expect(capture.checks()).toBe(0);
  expect(capture.events).toEqual([]);
  await page.evaluate(() => {
    Object.defineProperty(navigator, 'globalPrivacyControl', { value: false });
    window.dispatchEvent(new Event('focus'));
  });
  await expect(status).toContainText('Browser sharing is on');
  await expect.poll(capture.views).toEqual(['rundown']);
  await page.evaluate(() => {
    Object.defineProperty(navigator, 'doNotTrack', { value: '1' });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await expect(status).toContainText('Browser privacy signal detected');
  await close(page).click();
  await page.keyboard.press('Control+k');
  await page.getByLabel('Filter pages').fill('Reports');
  await page.keyboard.press('Enter');
  await expect(page.getByRole('button', { name: 'Refresh', exact: true })).toBeEnabled();
  expect(capture.events).toHaveLength(1);
  expect(capture.checks()).toBe(1);
});

test('skip unavailable, denied and failed screens, keeping the disclosure available to a member', async ({
  page,
  desk,
}) => {
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  const capture = await receiver(page);
  await page.goto(desk.origin + '/people');
  await expect(title(page, 'Administrator access required')).toBeVisible();
  await open(page);
  await expect(sharing(page).getByRole('status')).toContainText('Browser sharing is on');
  await close(page).click();
  await page.goto(desk.origin + '/missing');
  await expect(title(page, 'Page not found')).toBeVisible();
  // Both the preload and the actual module request must fail for the boundary.
  const chunk = '**/assets/reports-*.js';
  await page.route(chunk, (route) => route.abort());
  await page.goto(desk.origin + '/reports');
  await expect(title(page, 'This view could not load')).toBeVisible();
  await open(page);
  await expect(sharing(page).getByRole('status')).toContainText('Browser sharing is on');
  expect(capture.events).toEqual([]);
  await close(page).click();
  await page.unroute(chunk);
  await page.getByRole('button', { name: 'Reload page' }).click();
  await expect(title(page, 'Reports')).toBeVisible();
  await expect.poll(capture.views).toEqual(['reports']);
});

test('cancel pending browser work before signing out and restore sharing only after a failed sign-out', async ({
  page,
  desk,
}) => {
  const capture = await receiver(page);
  const held = Promise.withResolvers<void>();
  await page.route(
    event,
    async (r) => {
      await held.promise;
      await r.fulfill({ status: 204 });
    },
    { times: 1 }
  );
  const pending = page.waitForRequest(event);
  await page.goto(desk.origin);
  await expect(title(page, 'Rundown')).toBeVisible();
  const observation = await pending;
  const canceled = page.waitForEvent('requestfailed', (request) => request === observation);
  await page.route(
    '**/api/v1/session',
    (route) =>
      route.request().method() === 'DELETE'
        ? route.fulfill({ status: 503, json: { error: { code: 'internal' } } })
        : route.continue(),
    { times: 1 }
  );
  await account(page).click();
  const leave = page.getByRole('button', { name: 'Sign out' });
  await leave.click();
  await expect(page.getByText(/Sign out failed/)).toBeVisible();
  await canceled;
  held.resolve();
  await expect.poll(capture.checks).toBe(2);
  await disclosure(page).click();
  await expect(sharing(page).getByRole('status')).toContainText('Browser sharing is on');
  expect(capture.events).toEqual([]);
  await close(page).click();
  await account(page).click();
  await leave.click();
  await expect(title(page, 'Sign in')).toBeVisible();
  await page.reload();
  await expect(title(page, 'Sign in')).toBeVisible();
  expect(capture.checks()).toBe(2);
  expect(capture.events).toEqual([]);
});

test('start only after session recovery, discard an old task on access change and stop at expiry', async ({
  page,
  desk,
}) => {
  const capture = await receiver(page);
  await page.route(
    '**/api/v1/session',
    (r) => r.fulfill({ status: 503, json: { error: { code: 'internal' } } }),
    { times: 1 }
  );
  await page.goto(desk.origin + '/reports');
  await expect(title(page, 'Unable to reach this workspace')).toBeVisible();
  expect(capture.checks()).toBe(0);
  await page.getByRole('button', { name: 'Retry', exact: true }).click();
  const refresh = page.getByRole('button', { name: 'Refresh', exact: true });
  await expect(refresh).toBeEnabled();
  await expect.poll(capture.views).toEqual(['reports']);
  const held = Promise.withResolvers<void>();
  const report = '**/api/v1/capabilities/reports.posture';
  await page.route(
    report,
    async (route) => {
      await held.promise;
      await route.fulfill({ status: 503, json: { error: { code: 'internal' } } });
    },
    { times: 1 }
  );
  const requested = page.waitForRequest(report);
  await refresh.click();
  await requested;
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.evaluate(() =>
    window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }))
  );
  await expect(title(page, 'Rundown')).toBeVisible();
  await expect.poll(capture.views).toEqual(['reports', 'rundown']);
  expect(capture.events.at(-1)?.revision).toBe('fixture-2');
  const late = page.waitForResponse(report);
  held.resolve();
  await (await late).finished();
  await desk.owner`update sessions set expires_at=now()-interval '1 second'`;
  await refresh.click();
  await expect(title(page, 'Sign in')).toBeVisible();
  expect(capture.events.filter(({ revision }) => revision === 'fixture-2')).toHaveLength(1);
  expect(capture.events.some(({ signal }) => signal.event === 'security_task_failed')).toBe(false);
  expect(capture.checks()).toBe(2);
});

import path from 'node:path';
import { issueAdminSigninLink } from '@panoptes/capabilities/bootstrap';
import type { Page } from '@playwright/test';
import type { Sql } from '@panoptes/db';
import { startServer } from '../apps/api/src/server.js';
import { test as base, expect, waitForDestination } from './desk.js';

const heading = (page: Page, name: string) =>
  page.getByRole('heading', { name, level: 1, exact: true });
const operator = (page: Page) =>
  page.getByRole('button', { name: 'Account menu for Test operator' });
const operatorMenu = (page: Page) =>
  page.getByRole('button', { name: 'Account menu for Operator' });

// Keep invitation data inside the disposable fixture. Only check a Boolean for the
// address so a failure message can never include the original query string.
const cleanAddress = (page: Page, path: string) =>
  page.evaluate(
    (expected) => location.pathname === expected && !location.search && !location.hash,
    path
  );

type Installation = {
  origin: string;
  openInvitation: () => Promise<void>;
  signIns: () => Promise<number>;
  expire: () => void;
};

const test = base.extend<{ installation: Installation }>({
  installation: async ({ runJourney, page }, use) => {
    await runJourney(async (db) => {
      let time = Date.now();
      const now = () => new Date(time);
      const server = await startServer({
        db,
        now,
        port: 0,
        hostname: '127.0.0.1',
        siteDir: path.resolve('apps/site/dist'),
        log: () => {},
      });
      const origin = 'http://127.0.0.1:' + server.port;
      try {
        await use({
          origin,
          async openInvitation() {
            await page.goto(origin + '/signin');
            await waitForDestination(heading(page, 'Sign in'));
            const invitation = await issueAdminSigninLink(db, now, {
              email: 'operator@example.test',
              display_name: 'Test operator',
            });
            await page.evaluate((value) => {
              location.assign('/signin?token=' + encodeURIComponent(value));
            }, invitation.signin_token);
          },
          async signIns() {
            const rows =
              await db`select 1 from audit_log where capability='auth.signin' and outcome='ok'`;
            return rows.length;
          },
          expire() {
            // Let the normal twelve-hour session expire on the server.
            time += 13 * 60 * 60_000;
          },
        });
      } finally {
        await server.stop(1000);
      }
    });
  },
});

test('retry an interrupted invitation once and keep the invitation out of history', async ({
  page,
  installation,
}) => {
  let attempts = 0;
  await page.route(installation.origin + '/api/v1/session', (route) => {
    if (route.request().method() === 'POST' && ++attempts === 1)
      return route.abort('internetdisconnected');
    return route.continue();
  });
  await installation.openInvitation();
  await waitForDestination(heading(page, 'Unable to reach this workspace'));
  expect(await cleanAddress(page, '/signin')).toBe(true);
  await expect(operator(page)).toHaveCount(0);
  expect(await installation.signIns()).toBe(0);
  const entries = await page.evaluate(() => history.length);

  await page.getByRole('button', { name: 'Retry', exact: true }).click();
  await waitForDestination(heading(page, 'Rundown'));
  await expect(operator(page)).toBeVisible();
  expect(await cleanAddress(page, '/')).toBe(true);
  expect(await page.evaluate(() => history.length)).toBe(entries);
  await page.goto(installation.origin + '/jobs');
  await waitForDestination(heading(page, 'Jobs'));
  await page.goBack();
  await waitForDestination(heading(page, 'Rundown'));
  expect(await cleanAddress(page, '/')).toBe(true);
  await page.goForward();
  await waitForDestination(heading(page, 'Jobs'));
  expect(await cleanAddress(page, '/jobs')).toBe(true);
  await page.reload();
  await waitForDestination(heading(page, 'Jobs'));
  await expect(operator(page)).toBeVisible();
  expect(await cleanAddress(page, '/jobs')).toBe(true);
  expect(attempts).toBe(2);
  expect(await installation.signIns()).toBe(1);
});

// Headless pages remain visible across tab switches. Reproduce both browser
// visibility properties and the normal notification together.
async function visibility(page: Page, hidden: boolean) {
  await page.evaluate((hidden) => {
    Object.defineProperties(document, {
      hidden: { configurable: true, value: hidden },
      visibilityState: { configurable: true, value: hidden ? 'hidden' : 'visible' },
    });
    document.dispatchEvent(new Event('visibilitychange'));
  }, hidden);
}

for (const resume of [true, false]) {
  const reason = resume
    ? 'when a hidden tab returns with cross-tab support'
    : 'on the minute check without cross-tab support';
  test(
    'keep the operator through an outage and clear expired access ' + reason,
    async ({ page, installation }) => {
      if (!resume)
        await page.addInitScript(() => {
          Object.defineProperty(window, 'BroadcastChannel', { value: undefined });
        });
      await page.clock.install();
      await installation.openInvitation();
      await waitForDestination(heading(page, 'Rundown'));
      await page.goto(installation.origin + '/jobs');
      await waitForDestination(page.getByText('No jobs have been scheduled yet.'));
      await expect(operator(page)).toBeVisible();
      expect(await page.evaluate(() => typeof BroadcastChannel === 'function')).toBe(resume);

      // An independent inbox poll runs at the same times. Keep its 401 handling
      // out of the result so only the actual session check can clear the page.
      await page.route('**/api/v1/capabilities/notifications.count', (route) =>
        route.abort('internetdisconnected')
      );
      const session = installation.origin + '/api/v1/session';
      const check = () => (resume ? visibility(page, false) : page.clock.fastForward(60_000));
      if (resume) await visibility(page, true);
      let checks = 0;
      await page.route(session, (route) => {
        checks++;
        return checks === 1 ? route.abort('internetdisconnected') : route.continue();
      });
      await Promise.all([
        page.waitForEvent('requestfailed', (r) => r.url() === session && r.method() === 'GET'),
        check(),
      ]);
      await waitForDestination(heading(page, 'Jobs'));
      await expect(operator(page)).toBeVisible();

      if (resume) await visibility(page, true);
      await Promise.all([
        page.waitForResponse((r) => r.url() === session && r.status() === 200),
        check(),
      ]);
      await expect(operator(page)).toBeVisible();

      if (resume) await visibility(page, true);
      installation.expire();
      if (resume) {
        await page.clock.fastForward(60_000);
        await waitForDestination(heading(page, 'Jobs'));
        expect(checks).toBe(2);
      }
      await Promise.all([
        page.waitForResponse((r) => r.url() === session && r.status() === 401),
        check(),
      ]);
      await waitForDestination(heading(page, 'Sign in'));
      expect(checks).toBe(3);
      await expect(page.getByRole('alert')).toContainText('Your session has ended');
      await expect(operator(page)).toHaveCount(0);
      await expect(heading(page, 'Jobs')).toHaveCount(0);
      expect(await cleanAddress(page, '/signin')).toBe(true);
      await page.reload();
      await waitForDestination(heading(page, 'Sign in'));
      await expect(operator(page)).toHaveCount(0);
    }
  );
}

const password = 'Panoptes-Return-Password-2026';
const historyState = (page: Page) => page.evaluate(() => history.state as unknown);

async function setPassword(page: Page, origin: string) {
  const saved = await page.request.put(origin + '/api/v1/account/password', {
    headers: { origin },
    data: { new_password: password },
  });
  expect(saved.ok()).toBe(true);
}

async function signInWithPassword(page: Page, email = 'operator@example.test') {
  await page.getByLabel('Email', { exact: true }).fill(email);
  await page.getByLabel('Password', { exact: true }).fill(password);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
}

async function endSessionOn(page: Page, owner: Sql) {
  await owner`update sessions set expires_at=now()-interval '1 second'`;
  await visibility(page, false);
  await waitForDestination(heading(page, 'Sign in'));
  await expect(page.getByRole('alert')).toContainText('Your session has ended');
  expect(await cleanAddress(page, '/signin')).toBe(true);
}

test('open the linked finding after sign-in and keep its path out of the address and storage', async ({
  page,
  desk,
  context,
}) => {
  await setPassword(page, desk.origin);
  const [asset] = await desk.owner<{ id: string }[]>`
    insert into assets(key,kind,name) values('repo:acme/app','repo','acme/app') returning id`;
  if (!asset) throw new Error('Asset fixture failed');
  const [finding] = await desk.owner<{ id: string }[]>`
    insert into findings(asset_id,fingerprint,source,rule_id,severity,title,status,first_seen_at,last_seen_at)
    values(${asset.id},'fp-return-1','scanner','opengrep:sql-inj','critical',
           'Unparameterized billing query','open',now(),now()) returning id`;
  if (!finding) throw new Error('Finding fixture failed');

  await context.clearCookies();
  await page.goto(desk.origin + '/findings/' + finding.id + '?from=chat');
  await waitForDestination(heading(page, 'Sign in'));
  expect(await cleanAddress(page, '/signin')).toBe(true);
  await page.reload();
  await waitForDestination(heading(page, 'Sign in'));
  expect(await cleanAddress(page, '/signin')).toBe(true);
  expect(
    await page.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }]))
  ).not.toContain(finding.id);
  const entries = await page.evaluate(() => history.length);
  await page.getByLabel('Email', { exact: true }).fill('operator@example.test');
  await page.getByLabel('Password', { exact: true }).fill('Wrong-Password-Attempt-2026');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText('Invalid email or password.');

  await signInWithPassword(page);
  await waitForDestination(operatorMenu(page));
  expect(await cleanAddress(page, '/findings/' + finding.id)).toBe(true);
  await expect(page.getByText('Unparameterized billing query').first()).toBeVisible();
  expect(await page.evaluate(() => history.length)).toBe(entries);
  expect(await historyState(page)).toBeNull();
});

test('return to Jobs after the session ends there, but start another person at Rundown', async ({
  page,
  desk,
}) => {
  await setPassword(page, desk.origin);
  await page.goto(desk.origin + '/jobs');
  await waitForDestination(heading(page, 'Jobs'));
  await endSessionOn(page, desk.owner);
  await signInWithPassword(page);
  await waitForDestination(operatorMenu(page));
  await expect(heading(page, 'Jobs')).toBeVisible();
  expect(await cleanAddress(page, '/jobs')).toBe(true);

  // Give a second person the same synthetic password, then end the first person's session.
  await desk.owner`
    with person as (
      insert into accounts(email,display_name,role)
      values('night@example.test','Night shift','member') returning id
    )
    insert into account_passwords(account_id,password_hash)
    select person.id, saved.password_hash from person, account_passwords saved`;
  await endSessionOn(page, desk.owner);
  await signInWithPassword(page, 'night@example.test');
  await waitForDestination(page.getByRole('button', { name: 'Account menu for Night shift' }));
  await expect(heading(page, 'Rundown')).toBeVisible();
  expect(await cleanAddress(page, '/')).toBe(true);
});

test('keep every tab on its page after a sign-in elsewhere and forget the pages on sign-out', async ({
  page,
  desk,
  context,
}) => {
  await setPassword(page, desk.origin);
  await page.goto(desk.origin + '/jobs');
  await waitForDestination(heading(page, 'Jobs'));
  const other = await context.newPage();
  await other.goto(desk.origin + '/cases');
  await waitForDestination(heading(other, 'Cases'));

  const recheck = page.waitForResponse(
    (r) => r.url() === desk.origin + '/api/v1/session' && r.status() === 200
  );
  await other.evaluate(() => {
    const channel = new BroadcastChannel('desk-account');
    channel.postMessage('changed');
    channel.close();
  });
  await recheck;
  await waitForDestination(operatorMenu(page));
  await expect(heading(page, 'Jobs')).toBeVisible();
  expect(await cleanAddress(page, '/jobs')).toBe(true);
  await expect(heading(other, 'Cases')).toBeVisible();

  // Both tabs wait at Sign in. After a sign-in on one, reloading the other opens its own page.
  await endSessionOn(page, desk.owner);
  await endSessionOn(other, desk.owner);
  await signInWithPassword(other);
  await waitForDestination(heading(other, 'Cases'));
  await page.reload();
  await waitForDestination(heading(page, 'Jobs'));
  expect(await cleanAddress(page, '/jobs')).toBe(true);

  await operatorMenu(page).click();
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await waitForDestination(heading(page, 'Sign in'));
  await waitForDestination(heading(other, 'Sign in'));
  expect(await historyState(page)).toBeNull();
  expect(await historyState(other)).toBeNull();
  await signInWithPassword(page);
  await waitForDestination(heading(page, 'Rundown'));
  expect(await cleanAddress(page, '/')).toBe(true);
  await other.reload();
  await waitForDestination(heading(other, 'Rundown'));
  expect(await cleanAddress(other, '/')).toBe(true);
  await other.close();
});

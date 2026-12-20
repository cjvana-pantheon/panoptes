import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test as base, expect, type Page } from '@playwright/test';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { issueAdminSigninLink } from '@panoptes/capabilities/bootstrap';
import { planAction, planResult } from '@panoptes/core/chatgpt';
import { startServer } from '../apps/api/src/server.js';
import { exampleProvider } from '../apps/api/src/plan/__tests__/provider.js';
import { PlanError } from '../apps/api/src/plan/errors.js';
import { pairFixture, seedCase } from './investigator-fixture.js';

type Mode = 'browser' | 'device';
type Install = {
  db: Sql;
  account: string;
  origin: string;
  setup: ReturnType<typeof exampleProvider>['setup'];
  clock: { offset: number };
  actions: string[];
  links: string[];
  tick: () => void;
};
const test = base.extend<{ mode: Mode; install: Install }>({
  mode: ['browser', { option: true }],
  install: async ({ context, page, mode }, use) => {
    const directory = await mkdtemp(path.join(tmpdir(), 'desk-codex-fixture-'));
    try {
      await withRuntimeTestDb(async (db) => {
        const { setup, transport } = exampleProvider();
        const clock = { offset: 0 };
        let tick: (() => void) | undefined;
        const logs: object[] = [];
        const server = await startServer({
          db,
          port: 0,
          hostname: '127.0.0.1',
          planDirectory: directory,
          planTransport: transport,
          schedulePlan(run, delay) {
            expect(delay).toBe(30_000);
            tick = run;
            return setInterval(run, delay);
          },
          planMode: mode,
          now: () => new Date(Date.now() + clock.offset),
          siteDir: path.resolve('apps/site/dist'),
          log: (row) => logs.push(row),
        });
        const origin = 'http://127.0.0.1:' + server.port;
        try {
          const account = await issueAdminSigninLink(db, () => new Date(), {
            email: 'operator@example.test',
            display_name: 'Operator',
          });
          const session = await page.request.post(origin + '/api/v1/session', {
            headers: { origin },
            data: { signin_token: account.signin_token },
          });
          expect(session.ok()).toBe(true);
          const actions: string[] = [],
            links: string[] = [];
          // Intercept at context level so a new tab cannot reach the actual sign-in site.
          const outside: string[] = [];
          await context.route('**/*', (route) => {
            const request = route.request();
            const url = new URL(request.url());
            if (url.origin === origin) {
              if (url.pathname === '/api/v1/chatgpt') {
                const command = planAction.parse(request.postDataJSON());
                actions.push(command.action);
                expect(url.search).toBe('');
              }
              return route.continue();
            }
            if (
              url.href === 'https://auth.openai.com/oauth/authorize?example=1' ||
              url.href === 'https://auth.openai.com/codex/device' ||
              url.href === 'https://chatgpt.com/settings/usage'
            ) {
              links.push(url.pathname);
              return route.fulfill({
                status: 200,
                contentType: 'text/html',
                body: '<title>Local sign-in fixture</title>',
              });
            }
            outside.push('unexpected destination');
            return route.abort();
          });
          if (!tick) throw new Error('Scheduler did not register');
          await use({
            tick,
            db,
            account: account.account_id,
            origin,
            clock,
            setup,
            actions,
            links,
          });
          expect(outside).toEqual([]);
          expect(JSON.stringify(logs)).not.toMatch(
            /ABCD-1234|example\.test|authorize|attempt|signin_token/
          );
        } finally {
          await server.stop();
        }
      });
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
});

const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true });
const panel = (page: Page) => page.getByRole('region', { name: 'My draft usage' });
const prompt = (page: Page) => page.getByRole('dialog', { name: 'Sign in with ChatGPT' });
const welcome = (page: Page) =>
  page.getByRole('dialog', { name: 'Your ChatGPT plan is connected' });
const start = (page: Page) => button(page, 'Sign in with ChatGPT');
const attempts = (page: Page) => page.getByLabel('Draft attempts per 24 hours');
const reserve = (page: Page) => page.getByLabel('Keep available (%)');
const model = (page: Page) => page.getByLabel('Draft model', { exact: true });
async function visit(page: Page, install: Install) {
  await page.goto(install.origin + '/investigations');
  await expect(start(page)).toBeEnabled();
}
async function follow(page: Page, name: string) {
  const link = page.getByRole('link', { name, exact: true });
  await expect(link).toHaveAttribute('target', '_blank');
  await expect(link).toHaveAttribute('rel', 'noopener noreferrer');
  await expect(link).toHaveAttribute('referrerpolicy', 'no-referrer');
  const next = page.context().waitForEvent('page');
  await link.press('Enter');
  const popup = await next;
  await expect(popup).toHaveTitle('Local sign-in fixture');
  expect(await popup.evaluate(() => window.opener === null && document.referrer === '')).toBe(true);
  await popup.close();
}
async function acknowledge(page: Page) {
  await expect(welcome(page)).toBeVisible({ timeout: 10_000 });
  await button(page, 'Review limits').click();
  await expect(welcome(page)).toHaveCount(0);
  await expect(attempts(page)).toBeFocused();
}
async function fits(page: Page) {
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
  ).toBeLessThanOrEqual(1);
  const open = page.locator('dialog[open]');
  if (await open.count())
    expect(
      await open.evaluate((dialog) => dialog.scrollWidth - dialog.clientWidth)
    ).toBeLessThanOrEqual(1);
}

test('open ChatGPT explicitly, resume after reload and keep personal limits and paused model selection', async ({
  page,
  install,
}) => {
  await visit(page, install);
  await expect(panel(page)).toContainText('No ChatGPT plan connected');
  await expect(panel(page)).toContainText('related services, actors and signals');
  await expect(panel(page)).toContainText('excludes unrelated records');
  const cli = page.getByText('Pair a local AI runner instead');
  await cli.click();
  await expect(page.getByText(/pnpm investigator --connect/)).toBeVisible();
  await cli.click();
  await attempts(page).fill('7');
  await reserve(page).fill('96');
  await expect(start(page)).toBeDisabled();
  await expect(button(page, 'Save limits')).toBeDisabled();
  await button(page, 'Discard edits').click();
  await expect(reserve(page)).toHaveValue('25');
  await attempts(page).fill('7');
  await reserve(page).fill('31');
  await button(page, 'Save limits').click();
  await expect(start(page)).toBeEnabled();
  await start(page).press('Enter');
  await expect(prompt(page)).toBeVisible();
  await expect(prompt(page).locator('time')).toBeVisible();
  await expect(page.locator('dialog:modal')).toHaveCount(1);
  await expect(page.locator('input#reserve')).toBeDisabled();
  await expect(page.getByLabel('One-time code')).toHaveCount(0);
  await expect(page).toHaveURL(install.origin + '/investigations');
  expect(install.links).toEqual([]);
  await follow(page, 'Open ChatGPT');
  expect(install.links).toEqual(['/oauth/authorize']);
  await expect(page).toHaveURL(install.origin + '/investigations');
  await page.reload();
  await expect(prompt(page)).toBeVisible();
  await expect.poll(() => install.actions.includes('complete')).toBe(true);
  expect(install.actions.filter((a) => a === 'start')).toHaveLength(1);
  await fits(page);
  install.setup.approve();
  await acknowledge(page);
  await expect(start(page)).toHaveCount(0);
  await button(page, 'Hide settings').click();
  await expect(page.getByRole('link', { name: 'Manage usage', exact: true })).toBeVisible();
  await button(page, 'Usage settings').press('Enter');
  await expect(attempts(page)).toHaveValue('7');
  await expect(reserve(page)).toHaveValue('31');
  await expect(panel(page)).toContainText('Drafts paused');
  await expect(panel(page)).toContainText('80% remaining');
  await follow(page, 'Manage usage');
  await model(page).selectOption('example-large');
  await expect(model(page)).toHaveValue('example-large');
  await page.reload();
  await expect(model(page)).toHaveValue('example-large');
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(button(page, 'Enable drafts')).toHaveAccessibleDescription(
    /your allowance for any eligible case in the team queue, including requests from teammates/
  );
  await button(page, 'Enable drafts').click();
  await expect(panel(page)).toContainText('Using ChatGPT plan');
  await expect(model(page)).toBeDisabled();
  await reserve(page).fill('96');
  await expect(button(page, 'Save limits')).toBeDisabled();
  await button(page, 'Pause drafts').click();
  await expect(reserve(page)).toHaveValue('31');
  await expect(model(page)).toBeEnabled();
  await button(page, 'Sign out of ChatGPT').click();
  await button(page, 'Cancel').click();
  await expect(model(page)).toBeVisible();
  await button(page, 'Sign out of ChatGPT').click();
  await expect(page.getByRole('dialog')).toContainText('Other sign-ins stay connected');
  await button(page, 'Confirm sign out').click();
  await expect(start(page)).toBeEnabled();
  expect(install.setup.logouts).toBe(1);
  await expect(start(page)).toBeFocused();
  await page.reload();
  await expect(start(page)).toBeEnabled();
  await expect(reserve(page)).toHaveValue('31');
  await fits(page);
});

test.describe('device authorization', () => {
  test.use({ mode: 'device' });
  test('remove the device code and sign-in link when the local countdown ends', async ({
    page,
    install,
  }) => {
    await visit(page, install);
    await page.clock.install();
    await start(page).click();
    const code = page.getByLabel('One-time code');
    await expect(code).toBeVisible();
    await page.clock.fastForward(301_000);
    await expect(prompt(page)).toContainText('This sign-in has expired');
    await expect(code).toHaveCount(0);
    await expect(prompt(page).getByRole('link')).toHaveCount(0);
    await button(page, 'Cancel sign-in').click();
    await expect(start(page)).toBeEnabled();
  });

  test('copy one-time code, back out and recover through a manual copy in a new request', async ({
    page,
    install,
  }) => {
    await page.addInitScript(() => {
      let allowed = true;
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: {
          writeText(text: string) {
            if (!allowed || text !== 'ABCD-1234') return Promise.reject(new Error('not available'));
            allowed = false;
            return Promise.resolve();
          },
        },
      });
    });
    await visit(page, install);
    await start(page).click();
    const code = page.getByLabel('One-time code');
    await expect(code).toHaveValue('ABCD-1234');
    await expect(code).toHaveAttribute('readonly', '');
    await button(page, 'Copy code').click();
    await expect(prompt(page)).toContainText('Code copied');
    await fits(page);
    const resume = Promise.withResolvers<void>();
    await page.route(
      install.origin + '/api/v1/capabilities/investigator.limits',
      async (route) => {
        await resume.promise;
        await route.continue();
      },
      { times: 1 }
    );
    await page.keyboard.press('Escape');
    await expect(prompt(page)).toHaveCount(0);
    await expect(button(page, 'Checking...')).toBeVisible();
    resume.resolve();
    await expect(start(page)).toBeEnabled();
    await expect(start(page)).toBeFocused();
    await expect(panel(page)).toContainText('Sign-in cancelled');
    await start(page).click();
    await button(page, 'Copy code').click();
    await expect(prompt(page)).toContainText('Copy the selected code manually');
    await expect(code).toBeFocused();
    expect(
      await code.evaluate(
        (el: HTMLInputElement) => el.selectionStart === 0 && el.selectionEnd === el.value.length
      )
    ).toBe(true);
    await follow(page, 'Open device sign-in');
    expect(install.links).toEqual(['/codex/device']);
    await expect(page).toHaveURL(install.origin + '/investigations');
    install.setup.approve();
    await acknowledge(page);
    await expect(code).toHaveCount(0);
    await expect(panel(page)).toContainText('Drafts paused');
    await expect(reserve(page)).toHaveValue('25');
    expect(install.setup.lastMode).toBe('device');
    expect(
      await page.evaluate(
        () => !JSON.stringify([sessionStorage, localStorage, location.href]).includes('ABCD-1234')
      )
    ).toBe(true);
    await fits(page);
  });
});

test('keep a new CLI request pending until the active profile signs out explicitly', async ({
  page,
  install,
}) => {
  await visit(page, install);
  install.setup.auto = true;
  await start(page).click();
  await acknowledge(page);
  const compare = page.getByLabel('Confirmation label from this computer');
  async function openPairing() {
    await page.goto(install.origin + '/');
    await page.goto(
      install.origin + '/investigations#connect=' + 'a'.repeat(64) + '.Local123.41412'
    );
    await expect(page).toHaveURL(install.origin + '/investigations');
    await expect(panel(page)).toContainText('Your pairing request will stay open');
    await expect(compare).toHaveCount(0);
    await expect(start(page)).toHaveCount(0);
    expect(install.setup.logouts).toBe(0);
    await fits(page);
  }
  await openPairing();
  await button(page, 'Cancel pairing').click();
  await expect(button(page, 'Cancel pairing')).toHaveCount(0);
  await expect(model(page)).toBeEnabled();
  await openPairing();
  await button(page, 'Sign out of ChatGPT').click();
  await page.keyboard.press('Escape');
  await expect(panel(page)).toContainText('Your pairing request will stay open');
  await expect(compare).toHaveCount(0);
  await button(page, 'Sign out of ChatGPT').click();
  await button(page, 'Confirm sign out').click();
  await expect(compare).toBeEnabled();
  await expect(button(page, 'Confirm pairing')).toBeDisabled();
  expect(install.setup.logouts).toBe(1);
  await button(page, 'Cancel pairing').click();
  await expect(compare).toHaveCount(0);
  await expect(start(page)).toBeEnabled();
});

test('cancel during a slow poll without reopening the prompt on its late reply', async ({
  page,
  install,
}) => {
  await visit(page, install);
  await page.clock.install();
  const waiting = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  const finished = Promise.withResolvers<void>();
  await page.route('**/api/v1/chatgpt', async (route) => {
    if (planAction.parse(route.request().postDataJSON()).action !== 'complete')
      return route.fallback();
    // Hold a real pending response from the isolated local desk until after cancellation.
    const response = await route.fetch({ maxRedirects: 0 });
    waiting.resolve();
    await release.promise;
    await route.fulfill({ response });
    finished.resolve();
  });
  await start(page).click();
  await waiting.promise;
  await button(page, 'Cancel sign-in').click();
  await expect(panel(page)).toContainText('Sign-in cancelled');
  await expect(prompt(page)).toHaveCount(0);
  release.resolve();
  await finished.promise;
  await page.clock.fastForward(4_000);
  await expect(prompt(page)).toHaveCount(0);
  await expect(start(page)).toBeEnabled();
  await expect(panel(page)).toContainText('Sign-in cancelled');
});

test('show loading, handle a refused status check, and recover with an explicit retry', async ({
  page,
  install,
}) => {
  const hold = Promise.withResolvers<void>();
  await page.route('**/api/v1/chatgpt', async (route) => {
    await hold.promise;
    await route.fulfill({ status: 403, json: { error: { code: 'forbidden' } } });
  });
  await page.goto(install.origin + '/investigations');
  await expect(panel(page)).toContainText('Checking personal draft connection');
  await expect(start(page)).toHaveCount(0);
  hold.resolve();
  await expect(panel(page)).toContainText('Check access with your workspace administrator');
  await expect(start(page)).toHaveCount(0);
  await page.unroute('**/api/v1/chatgpt');
  await button(page, 'Retry').click();
  await expect(start(page)).toBeEnabled();
  await page.route(
    '**/api/v1/chatgpt',
    (route) => route.fulfill({ status: 409, json: { error: { code: 'conflict' } } }),
    { times: 1 }
  );
  await start(page).click();
  await expect(panel(page)).toContainText('Your connection or usage settings changed');
  await button(page, 'Check again').click();
  await expect(button(page, 'Check again')).toHaveCount(0);
  await expect(start(page)).toBeEnabled();
  expect(install.setup.attempts).toBe(0);
});

test('keep a paired computer through cancellation, denial and expiry, then replace it paused on approval', async ({
  page,
  install,
}) => {
  await pairFixture(install.db, install.account, new Date());
  await visit(page, install);
  const paired = panel(page).getByText('Local runner', { exact: true });
  await expect(paired).toBeVisible();
  await follow(page, 'Manage usage');
  await expect(panel(page)).toContainText('Your computer stays paired until sign-in succeeds');
  await start(page).click();
  await button(page, 'Cancel sign-in').click();
  await expect(prompt(page)).toHaveCount(0);
  await expect(paired).toBeVisible();
  await expect(start(page)).toBeFocused();
  await start(page).click();
  await expect(prompt(page)).toBeVisible();
  install.setup.deny();
  await expect(panel(page)).toContainText('did not approve', { timeout: 8000 });
  await expect(paired).toBeVisible();
  await start(page).click();
  await expect(prompt(page)).toBeVisible();
  install.clock.offset += 301_000;
  await expect(panel(page)).toContainText('The sign-in expired', { timeout: 8000 });
  await expect(paired).toBeVisible();
  install.setup.auto = true;
  await start(page).click();
  await acknowledge(page);
  await expect(paired).toHaveCount(0);
  await expect(panel(page)).toContainText('Drafts paused');
  await expect(button(page, 'Enable drafts')).toBeEnabled();
  expect(install.setup.attempts).toBe(0);
});

test('stop polling on transport failure and resume only by explicit retry', async ({
  page,
  install,
}) => {
  await visit(page, install);
  await page.clock.install();
  const delayed = Promise.withResolvers<void>();
  const held = Promise.withResolvers<void>();
  await page.route('**/api/v1/chatgpt', async (route) => {
    if (planAction.parse(route.request().postDataJSON()).action !== 'complete')
      return route.fallback();
    delayed.resolve();
    await held.promise;
    await route.fulfill({ status: 503, json: { error: { code: 'internal' } } });
  });
  await start(page).click();
  await expect(prompt(page)).toBeVisible();
  await delayed.promise;
  await expect(button(page, 'Cancel sign-in')).toBeEnabled();
  held.resolve();
  await expect(prompt(page)).toContainText('Checking paused');
  await page.unroute('**/api/v1/chatgpt');
  const actions = [...install.actions];
  await page.clock.fastForward(3000);
  expect(install.actions).toEqual(actions);
  install.setup.approve();
  await button(page, 'Retry').click();
  await acknowledge(page);
  await expect(panel(page)).toContainText('Drafts paused');
});

test('hold a lost draft model across refresh and reload until a person pauses, selects and enables it', async ({
  page,
  install,
}) => {
  await visit(page, install);
  install.setup.auto = true;
  await start(page).click();
  await acknowledge(page);
  await model(page).selectOption('example-large');
  await expect(model(page)).toHaveValue('example-large');
  await button(page, 'Enable drafts').click();
  await expect(button(page, 'Pause drafts')).toBeEnabled();
  const catalog = install.setup.models;
  install.setup.models = catalog.filter((m) => m.slug !== 'example-large');
  await button(page, 'Refresh allowance').click();
  await expect(panel(page)).toContainText('Pause drafts, then choose a model');
  const mode = panel(page).getByText('Drafts on hold', { exact: true });
  await expect(mode).toBeVisible();
  await expect(mode).toHaveAttribute('data-mode', 'waiting');
  await expect(panel(page).getByText('Drafts enabled', { exact: true })).toHaveCount(0);
  await expect(model(page)).toHaveValue('');
  await expect(model(page)).toBeDisabled();
  await expect(model(page).getByRole('option', { name: 'Example large' })).toHaveCount(0);
  await button(page, 'Retry connection').click();
  await expect(button(page, 'Retry connection')).toBeEnabled();
  await page.reload();
  await expect(model(page)).toHaveValue('');
  await expect(mode).toBeVisible();
  await button(page, 'Pause drafts').click();
  await expect(mode).toHaveCount(0);
  await expect(panel(page).getByText('Drafts paused', { exact: true })).toBeVisible();
  await expect(model(page)).toBeEnabled();
  await expect(button(page, 'Enable drafts')).toBeDisabled();
  await expect(panel(page)).toContainText('Choose a model before you enable drafts');
  install.setup.models = catalog;
  await button(page, 'Retry connection').click();
  await expect(model(page).getByRole('option', { name: 'Example large' })).toHaveCount(1);
  await expect(model(page)).toHaveValue('');
  await expect(button(page, 'Enable drafts')).toBeDisabled();
  await fits(page);
  await model(page).selectOption('example-small');
  await expect(button(page, 'Enable drafts')).toBeEnabled();
  await expect(panel(page)).not.toContainText('on hold');
  await expect(panel(page).getByText('Drafts paused', { exact: true })).toBeVisible();
  expect(install.setup.attempts).toBe(0);
  await button(page, 'Enable drafts').click();
  await expect(button(page, 'Pause drafts')).toBeEnabled();
  await page.reload();
  await expect(model(page)).toHaveValue('example-small');
  await expect(model(page)).toBeDisabled();
});

test('recover after provider unavailability, a missing model and a reserve or usage limit', async ({
  page,
  install,
}) => {
  await visit(page, install);
  install.setup.offline = true;
  await start(page).click();
  await expect(panel(page)).toContainText('could not reach ChatGPT');
  install.setup.offline = false;
  install.setup.catalog = false;
  install.setup.auto = true;
  await start(page).click();
  await expect(welcome(page)).toContainText('No eligible model', { timeout: 8000 });
  await acknowledge(page);
  await expect(button(page, 'Enable drafts')).toBeDisabled();
  install.setup.catalog = true;
  install.setup.remaining = null;
  await button(page, 'Retry connection').click();
  await expect(panel(page)).toContainText('Allowance unavailable');
  const meter = panel(page).getByRole('meter', { name: 'Reported Codex allowance' });
  await expect(meter).toHaveCount(0);
  await expect(button(page, 'Enable drafts')).toBeDisabled();
  install.setup.remaining = 30;
  await button(page, 'Retry connection').click();
  await expect(panel(page)).toContainText('30% remaining');
  await expect(meter).toHaveAttribute('aria-valuenow', '30');
  await expect(meter).toHaveAttribute('aria-valuetext', '30% remaining. Reserve 25%.');
  await expect(meter.locator('.plan-available')).toHaveJSProperty('hidden', false);
  await expect(button(page, 'Enable drafts')).toBeEnabled();
  const baseline = install.setup.inspections;
  await reserve(page).fill('30');
  await expect(meter).toHaveAttribute('aria-valuetext', '30% remaining. Reserve 25%.');
  await button(page, 'Save limits').click();
  await expect(meter).toHaveAttribute('aria-valuetext', '30% remaining. Reserve 30%.');
  await expect(meter.locator('..')).toHaveAttribute('data-held', 'true');
  for (const selector of ['.plan-reserve', '.plan-available']) {
    const ratio = await meter
      .locator(selector)
      .evaluate(
        (el) =>
          el.getBoundingClientRect().width / (el.parentElement?.getBoundingClientRect().width ?? 1)
      );
    expect(ratio).toBeCloseTo(0.3, 2);
  }
  await expect(panel(page)).toContainText('Holding your reserve');
  await expect(button(page, 'Enable drafts')).toBeDisabled();
  await reserve(page).fill('29');
  await button(page, 'Save limits').click();
  await expect(button(page, 'Enable drafts')).toBeEnabled();
  expect(install.setup.inspections).toBe(baseline);
  install.setup.remaining = 17;
  await button(page, 'Refresh allowance').click();
  await expect(panel(page)).toContainText('17% remaining');
  await expect(meter).toHaveAttribute('aria-valuetext', '17% remaining. Reserve 29%.');
  await expect(button(page, 'Enable drafts')).toBeDisabled();
  install.setup.remaining = 90;
  await button(page, 'Retry connection').click();
  await expect(button(page, 'Enable drafts')).toBeEnabled();
  await page.reload();
  await expect(reserve(page)).toHaveValue('29');
  await expect(meter).toHaveAttribute('aria-valuetext', '90% remaining. Reserve 29%.');
  await expect(meter.locator('..')).toHaveAttribute('data-held', 'false');
  install.setup.revocation = false;
  await button(page, 'Sign out of ChatGPT').click();
  await button(page, 'Confirm sign out').click();
  await expect(start(page)).toBeEnabled();
  await expect(panel(page)).toContainText('could not confirm remote sign-out');
});

test('create one local draft, enforce the daily cap and keep the verdict with a human reviewer', async ({
  page,
  install,
}) => {
  test.setTimeout(100_000);
  await seedCase(install.db);
  await visit(page, install);
  await attempts(page).fill('1');
  await button(page, 'Save limits').click();
  await expect(panel(page)).toContainText('Your usage limits were saved.');
  await expect(attempts(page)).toHaveValue('1');
  install.setup.auto = true;
  await start(page).click();
  await acknowledge(page);
  expect(install.setup.responses).toHaveLength(0);
  await button(page, 'Enable drafts').click();
  await expect(button(page, 'Pause drafts')).toBeEnabled();
  // Keep the desktop journey on the actual 30-second cadence.
  if (test.info().project.name !== 'desktop') install.tick();
  await expect
    .poll(() => install.setup.responses.length, { timeout: 60_000, intervals: [500, 1000, 2000] })
    .toBe(1);
  await expect.poll(() => draftOutcome(install)).toBe('draft');
  await button(page, 'Check connection').click();
  await expect(panel(page)).toContainText('Daily limit reached');
  await expect(panel(page)).toContainText('75 reported tokens');
  await button(page, 'Refresh').click();
  await expect(page.getByText('One sign-in failed.')).toBeVisible();
  await button(page, 'Record verdict').click();
  await expect(page.getByText('Verdict and note recorded. The case remains open.')).toBeVisible();
  await button(page, 'Pause drafts').click();
  await expect(model(page)).toBeEnabled();
  expect(install.setup.attempts).toBe(1);
});

async function draftOutcome({ db }: Install) {
  const [run] = await db<{ outcome: string }[]>`select outcome from investigator_runs`;
  return run?.outcome;
}

async function holdDraft(
  page: Page,
  install: Install,
  finish: Promise<void>,
  problem: 'limit' | 'remote' = 'limit'
) {
  test.setTimeout(100_000);
  await seedCase(install.db);
  await visit(page, install);
  install.setup.auto = true;
  install.setup.draft = async () => {
    await finish;
    throw new PlanError(problem);
  };
  await start(page).click();
  await acknowledge(page);
  await button(page, 'Enable drafts').click();
  await expect(button(page, 'Pause drafts')).toBeEnabled();
  install.tick();
  await expect
    .poll(() => install.setup.attempts, { timeout: 60_000, intervals: [500, 1000, 2000] })
    .toBe(1);
  await page.reload();
  await expect(panel(page).getByText('Draft in progress').filter({ visible: true })).toHaveCount(1);
  await expect(button(page, 'Check connection')).toBeEnabled();
  await fits(page);
  await button(page, 'Usage settings').press('Enter');
}

test('follow a running draft through a refusal without losing usage edits or sending another prompt', async ({
  page,
  install,
}) => {
  const finish = Promise.withResolvers<void>();
  const releaseRead = Promise.withResolvers<void>();
  const reading = Promise.withResolvers<void>();
  try {
    await holdDraft(page, install, finish.promise);
    await attempts(page).focus();
    await page.route(
      '**/capabilities/investigator.limits',
      async (route) => {
        reading.resolve();
        await releaseRead.promise;
        await route.continue();
      },
      { times: 1 }
    );
    await reading.promise;
    await expect(attempts(page)).toBeFocused();
    await expect(button(page, 'Pause drafts')).toBeEnabled();
    await attempts(page).selectText();
    await page.keyboard.type('4');
    await expect(attempts(page)).toHaveValue('4');
    await button(page, 'Hide settings').click();
  } finally {
    finish.resolve();
    releaseRead.resolve();
  }
  await expect.poll(() => draftOutcome(install)).toBe('failed');
  await button(page, 'Usage settings').click();
  await expect(attempts(page)).toHaveValue('4');
  await button(page, 'Discard edits').click();
  await expect(panel(page)).toContainText('Your usage limit or reserve', { timeout: 15000 });
  await expect(panel(page).getByText('Draft in progress')).toHaveCount(0);
  await expect(attempts(page)).toHaveValue('5');
  await expect(panel(page)).toContainText('Drafts on hold');
  await fits(page);
  await button(page, 'Pause drafts').click();
  await expect(panel(page)).toContainText('Drafts paused');
  await page.reload();
  await expect(panel(page)).toContainText('Your usage limit or reserve');
  await expect(panel(page)).toContainText('Drafts paused');
  expect(install.setup.responses).toHaveLength(1);
  expect(install.setup.attempts).toBe(1);
});

test('pause drafts while a slow background read still shows drafts enabled', async ({
  page,
  install,
}) => {
  const finish = Promise.withResolvers<void>();
  const releaseRead = Promise.withResolvers<void>();
  const reading = Promise.withResolvers<void>();
  try {
    await holdDraft(page, install, finish.promise);
    await page.route(
      '**/capabilities/investigator.limits',
      async (route) => {
        const response = await route.fetch({ maxRedirects: 0 });
        reading.resolve();
        await releaseRead.promise;
        await route.fulfill({ response });
      },
      { times: 1 }
    );
    await reading.promise;
    await button(page, 'Pause drafts').press('Enter');
    await expect(panel(page)).toContainText('Drafts paused');
    await expect(panel(page)).toContainText('An active draft may still finish');
  } finally {
    releaseRead.resolve();
    finish.resolve();
  }
  await expect(panel(page)).toContainText('Your usage limit or reserve', { timeout: 15000 });
  await expect(panel(page)).toContainText('Drafts paused');
  await expect(button(page, 'Enable drafts')).toBeDisabled();
  expect(install.setup.attempts).toBe(1);
});

test('recover a background refresh after an interruption without repeating the draft', async ({
  page,
  install,
}) => {
  const finish = Promise.withResolvers<void>();
  try {
    await holdDraft(page, install, finish.promise);
    await attempts(page).focus();
    await page.route('**/capabilities/investigator.limits', (route) => route.abort(), { times: 1 });
    await expect(panel(page)).toContainText('Usage could not refresh', { timeout: 15000 });
    await expect(attempts(page)).toBeFocused();
    await expect(button(page, 'Pause drafts')).toBeEnabled();
  } finally {
    finish.resolve();
  }
  await expect.poll(() => draftOutcome(install)).toBe('failed');
  await button(page, 'Check connection').click();
  await expect(panel(page)).toContainText('Your usage limit or reserve');
  await expect(panel(page)).not.toContainText('Usage could not refresh');
  await expect(panel(page)).not.toContainText('Draft in progress');
  expect(install.setup.attempts).toBe(1);
});

test('recheck the local profile if a manual status read crosses draft settlement', async ({
  page,
  install,
}) => {
  const finish = Promise.withResolvers<void>();
  const reading = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  try {
    await holdDraft(page, install, finish.promise);
    await page.route(
      '**/api/v1/chatgpt',
      async (route) => {
        const response = await route.fetch({ maxRedirects: 0 });
        expect(response.ok()).toBe(true);
        expect(await response.json()).toMatchObject({ problem: null, remaining: 80 });
        reading.resolve();
        await release.promise;
        await route.fulfill({ response });
      },
      { times: 1 }
    );
    await button(page, 'Check connection').click();
    await reading.promise;
    finish.resolve();
    await expect.poll(() => draftOutcome(install)).toBe('failed');
  } finally {
    finish.resolve();
    release.resolve();
  }
  await expect(panel(page)).toContainText('Your usage limit or reserve', { timeout: 15000 });
  await expect(panel(page)).toContainText('Holding your reserve');
  await expect(panel(page)).not.toContainText('Draft in progress');
  await expect(panel(page)).not.toContainText('80% remaining');
  expect(install.setup.inspections).toBe(2);
  expect(install.setup.attempts).toBe(1);
});

async function pauseInSecondTab(page: Page, origin: string) {
  const other = await page.context().newPage();
  try {
    await other.goto(origin + '/investigations');
    await button(other, 'Usage settings').click();
    await button(other, 'Pause drafts').click();
    await expect(panel(other)).toContainText('Drafts paused');
  } finally {
    await other.close();
  }
}

test('preserve edits after another tab pauses and a manual check is slow or fails', async ({
  page,
  install,
}) => {
  const finish = Promise.withResolvers<void>();
  const reading = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  try {
    await holdDraft(page, install, finish.promise);
    await pauseInSecondTab(page, install.origin);
    await expect(panel(page)).toContainText('Drafts paused', { timeout: 15000 });
    await attempts(page).fill('4');
    await expect(button(page, 'Save limits')).toBeEnabled();
    await page.route(
      '**/capabilities/investigator.limits',
      async (route) => {
        reading.resolve();
        await release.promise;
        await route.continue();
      },
      { times: 1 }
    );
    await button(page, 'Check connection').click();
    try {
      await reading.promise;
      await expect(attempts(page)).toBeDisabled();
      await expect(panel(page)).toContainText('Drafts paused');
      await expect(attempts(page)).toHaveValue('4');
    } finally {
      release.resolve();
    }
    await expect(attempts(page)).toBeEnabled();
    await expect(attempts(page)).toHaveValue('4');
    await page.route('**/capabilities/investigator.limits', (route) => route.abort(), { times: 1 });
    await button(page, 'Check connection').click();
    await expect(panel(page).getByRole('alert')).toBeVisible();
    await expect(attempts(page)).toHaveValue('4');
    await expect(button(page, 'Save limits')).toBeDisabled();
    await button(page, 'Check connection').click();
    await expect(button(page, 'Save limits')).toBeEnabled();
    await expect(attempts(page)).toHaveValue('4');
    await expect(panel(page)).toContainText('Drafts paused');
    await button(page, 'Discard edits').click();
    await expect(attempts(page)).toHaveValue('5');
  } finally {
    release.resolve();
    finish.resolve();
  }
  await expect(panel(page)).toContainText('Your usage limit or reserve', { timeout: 15000 });
  await expect(panel(page)).toContainText('Drafts paused');
  expect(install.setup.attempts).toBe(1);
  expect(install.setup.inspections).toBe(2);
});

test('refresh a hold that settles during the background check of a pause from another tab', async ({
  page,
  install,
}) => {
  const finish = Promise.withResolvers<void>();
  const read = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  try {
    await holdDraft(page, install, finish.promise);
    await page.route(
      '**/api/v1/chatgpt',
      async (route) => {
        const response = await route.fetch({ maxRedirects: 0 });
        expect(response.ok()).toBe(true);
        expect(await response.json()).toMatchObject({ problem: null, remaining: 80 });
        read.resolve();
        await release.promise;
        await route.fulfill({ response });
      },
      { times: 1 }
    );
    await pauseInSecondTab(page, install.origin);
    await read.promise;
    finish.resolve();
    await expect.poll(() => draftOutcome(install)).toBe('failed');
  } finally {
    finish.resolve();
    release.resolve();
  }
  await expect(panel(page)).toContainText('Your usage limit or reserve', { timeout: 15000 });
  await expect(panel(page)).toContainText('Drafts paused');
  await expect(panel(page)).not.toContainText('80% remaining');
  await expect(panel(page)).not.toContainText('Draft in progress');
  await expect(button(page, 'Retry connection')).toBeEnabled();
  await expect(button(page, 'Enable drafts')).toBeDisabled();
  expect(install.setup.attempts).toBe(1);
  expect(install.setup.inspections).toBe(2);
});

for (const phase of ['request', 'response', 'interrupted response'] as const) {
  test(
    'drop the old pairing when another tab signs out during the first status ' + phase,
    async ({ page, install, context }) => {
      await visit(page, install);
      install.setup.auto = true;
      await start(page).click();
      await acknowledge(page);
      const other = await context.newPage();
      const release = Promise.withResolvers<void>();
      const reading = Promise.withResolvers<void>();
      const inspections = install.setup.inspections;
      let requests = 0;
      try {
        await other.route('**/api/v1/chatgpt', async (route) => {
          requests++;
          expect(planAction.parse(route.request().postDataJSON()).action).toBe('status');
          if (requests === 2 && phase === 'interrupted response') return route.abort();
          if (requests !== 1) return route.continue();
          if (phase === 'request') {
            reading.resolve();
            await release.promise;
            return route.continue();
          }
          const response = await route.fetch({ maxRedirects: 0 });
          expect(response.ok()).toBe(true);
          expect(await response.json()).toMatchObject({ direct: true, remaining: 80 });
          reading.resolve();
          await release.promise;
          return route.fulfill({ response });
        });
        const initial = other.waitForResponse('**/capabilities/investigator.limits');
        await other.goto(install.origin + '/investigations');
        expect((await initial).ok()).toBe(true);
        await expect(attempts(other)).toHaveValue('5');
        await reading.promise;
        await button(page, 'Sign out of ChatGPT').click();
        await button(page, 'Confirm sign out').click();
        await expect(start(page)).toBeEnabled();
        release.resolve();
        if (phase === 'interrupted response') {
          await expect(panel(other)).toContainText('Usage could not refresh');
          await expect(panel(other)).not.toContainText('80% remaining');
          await expect(button(other, 'Sign out of ChatGPT')).toHaveCount(0);
          await expect(start(other)).toHaveCount(0);
          await button(other, 'Check connection').press('Enter');
        }
        await expect(start(other)).toBeEnabled();
        await expect(panel(other)).toContainText('No ChatGPT plan connected');
        await expect(panel(other)).not.toContainText('80% remaining');
        await expect(panel(other)).not.toContainText('Usage could not refresh');
        await expect(panel(other).getByText('Local runner', { exact: true })).toHaveCount(0);
        await expect(button(other, 'Disconnect')).toHaveCount(0);
        await expect(button(other, 'Sign out of ChatGPT')).toHaveCount(0);
        expect(requests).toBe(phase === 'request' ? 1 : phase === 'response' ? 2 : 3);
        await other.reload();
        await expect(start(other)).toBeEnabled();
        await expect(panel(other)).toContainText('No ChatGPT plan connected');
        expect(install.setup.inspections).toBe(inspections);
        expect(install.setup.logouts).toBe(1);
        expect(install.setup.attempts).toBe(0);
      } finally {
        release.resolve();
        await other.close();
      }
    }
  );
}

test('keep an observed draft hold when later manual status reads fail', async ({
  page,
  install,
}) => {
  const finish = Promise.withResolvers<void>();
  try {
    await holdDraft(page, install, finish.promise, 'remote');
  } finally {
    finish.resolve();
  }
  const message = 'Codex did not say why the request failed';
  await expect(panel(page)).toContainText(message, { timeout: 15000 });
  await expect(button(page, 'Retry connection')).toBeDisabled();
  for (const failure of ['busy', 'offline']) {
    await page.route(
      '**/api/v1/chatgpt',
      (route) =>
        failure === 'busy'
          ? route.fulfill({ status: 409, json: { error: { code: 'conflict' } } })
          : route.abort(),
      { times: 1 }
    );
    await button(page, 'Check connection').press('Enter');
    const warning =
      failure === 'busy'
        ? 'The desk is busy updating'
        : 'The desk could not check personal draft sign-in';
    await expect(panel(page)).toContainText(warning);
    await expect(button(page, 'Check connection')).toBeEnabled();
    await expect(panel(page)).toContainText(message);
    await expect(panel(page)).not.toContainText('80% remaining');
    await expect(button(page, 'Refresh allowance')).toHaveCount(0);
    await expect(button(page, 'Retry connection')).toBeDisabled();
    await expect(button(page, 'Pause drafts')).toBeEnabled();
    await expect(panel(page)).toContainText('1 / 5 attempts');
    await button(page, 'Check connection').click();
    await expect(button(page, 'Check connection')).toBeEnabled();
    await expect(panel(page)).not.toContainText(warning);
    await expect(panel(page)).toContainText(message);
    await expect(button(page, 'Retry connection')).toBeDisabled();
  }
  await page.reload();
  await expect(panel(page)).toContainText(message);
  await expect(button(page, 'Retry connection')).toBeDisabled();
  expect(install.setup.inspections).toBe(3);
  expect(install.setup.attempts).toBe(1);
  expect(install.setup.logouts).toBe(0);
});

test('retain the pause from a second tab when a later refresh fails', async ({ page, install }) => {
  const finish = Promise.withResolvers<void>();
  try {
    await holdDraft(page, install, finish.promise);
    await pauseInSecondTab(page, install.origin);
    await expect(panel(page)).toContainText('Drafts paused', { timeout: 15000 });
    await page.route('**/capabilities/investigator.limits', (r) => r.abort(), { times: 1 });
    await expect(panel(page)).toContainText('Usage could not refresh', { timeout: 15000 });
    await expect(panel(page)).toContainText('Drafts paused');
    await expect(button(page, 'Enable drafts')).toBeVisible();
    await expect(button(page, 'Pause drafts')).toHaveCount(0);
  } finally {
    finish.resolve();
  }
  await expect.poll(() => draftOutcome(install)).toBe('failed');
  await button(page, 'Check connection').click();
  await expect(panel(page)).toContainText('Your usage limit or reserve');
  await expect(panel(page)).not.toContainText('Usage could not refresh');
  await expect(panel(page)).toContainText('Drafts paused');
  expect(install.setup.attempts).toBe(1);
});

test('report an unclear draft failure without saying the connected account signed out', async ({
  page,
  install,
}) => {
  test.setTimeout(100_000);
  await seedCase(install.db);
  await visit(page, install);
  install.setup.auto = true;
  install.setup.draft = () => Promise.reject(new PlanError('remote'));
  await start(page).click();
  await acknowledge(page);
  await button(page, 'Enable drafts').click();
  await expect(button(page, 'Pause drafts')).toBeEnabled();
  const before = install.setup.inspections;
  install.tick();
  await expect
    .poll(() => draftOutcome(install), {
      timeout: 60_000,
      intervals: [500, 1000, 2000],
    })
    .toBe('failed');
  await page.reload();
  await expect(panel(page)).toContainText('Codex did not say why the request failed');
  await expect(panel(page)).toContainText('Pause drafts, then choose Retry connection');
  await expect(button(page, 'Retry connection')).toBeDisabled();
  await expect(button(page, 'Check connection')).toBeEnabled();
  await expect(panel(page)).not.toContainText('sign-out');
  await expect(button(page, 'Sign out of ChatGPT')).toBeEnabled();
  await expect(panel(page)).toContainText('Drafts on hold');
  await fits(page);
  await button(page, 'Pause drafts').click();
  await expect(panel(page)).toContainText('Drafts paused');
  await button(page, 'Check connection').click();
  await expect(button(page, 'Retry connection')).toBeEnabled();
  await expect(panel(page)).not.toContainText('Pause drafts, then choose Retry connection');
  await expect(panel(page)).toContainText('Choose Retry connection to check your plan');
  expect(install.setup.inspections).toBe(before + 2);
  await button(page, 'Retry connection').click();
  await expect(button(page, 'Enable drafts')).toBeEnabled();
  await expect(panel(page)).toContainText('Drafts paused');
  await expect(panel(page)).not.toContainText('Codex did not say why');
  expect(install.setup.inspections).toBe(before + 3);
  expect(install.setup.attempts).toBe(1);
  expect(install.setup.logouts).toBe(0);
});

test('recover a missing draft model when other choices remain available', async ({
  page,
  install,
}) => {
  test.setTimeout(100_000);
  await seedCase(install.db);
  await visit(page, install);
  const catalog = install.setup.models;
  const finish = Promise.withResolvers<void>();
  install.setup.auto = true;
  install.setup.draft = async () => {
    await finish.promise;
    install.setup.models = catalog.filter((m) => m.slug !== 'example-small');
    install.setup.remaining = 0;
    throw new PlanError('remote');
  };
  try {
    await start(page).click();
    await acknowledge(page);
    await expect(model(page)).toHaveValue('example-small');
    await button(page, 'Enable drafts').click();
    await expect(button(page, 'Pause drafts')).toBeEnabled();
    install.tick();
    await expect.poll(() => install.setup.attempts, { timeout: 60_000 }).toBe(1);
    await page.reload();
    await expect(panel(page).getByText('Draft in progress').filter({ visible: true })).toHaveCount(
      1
    );
    await expect(button(page, 'Usage settings')).toBeVisible();
  } finally {
    finish.resolve();
  }
  const notice = panel(page).getByRole('alert');
  await expect(notice).toContainText('Your draft model is unavailable.', { timeout: 15000 });
  await expect(notice).toContainText('Pause drafts, then choose Retry connection');
  await expect(panel(page)).not.toContainText('No eligible model');
  await expect(panel(page)).not.toContainText('80% remaining');
  await expect(model(page)).toHaveCount(0);
  await expect(panel(page)).toContainText('Drafts on hold');
  await fits(page);
  await button(page, 'Pause drafts').press('Enter');
  await expect(panel(page)).toContainText('Drafts paused');
  await page.reload();
  await button(page, 'Check connection').click();
  await expect(notice).toContainText('Choose Retry connection to see available models.');
  await expect(notice).not.toContainText('Pause drafts');
  await expect(model(page)).toHaveCount(0);
  await expect(button(page, 'Enable drafts')).toBeDisabled();
  expect(install.setup.inspections).toBe(3);
  install.setup.models = catalog;
  install.setup.remaining = 80;
  await button(page, 'Retry connection').click();
  await expect(model(page)).toHaveValue('');
  await expect(model(page).getByRole('option', { name: 'Example small' })).toHaveCount(1);
  await expect(button(page, 'Enable drafts')).toBeDisabled();
  await model(page).selectOption('example-large');
  await expect(button(page, 'Enable drafts')).toBeEnabled();
  await button(page, 'Enable drafts').click();
  await expect(button(page, 'Pause drafts')).toBeEnabled();
  await page.reload();
  await button(page, 'Usage settings').click();
  await expect(model(page)).toHaveValue('example-large');
  await expect(model(page)).toBeDisabled();
  expect(install.setup.inspections).toBe(4);
  expect(install.setup.attempts).toBe(1);
  expect(install.setup.responses).toHaveLength(1);
});

test('explain provider limits on a queued task and retry the allowance while staying paused', async ({
  page,
  install,
}) => {
  test.setTimeout(100_000);
  await seedCase(install.db);
  await visit(page, install);
  install.setup.auto = true;
  install.setup.draft = () => {
    install.setup.remaining = 25;
    return Promise.reject(new PlanError('remote'));
  };
  await start(page).click();
  await acknowledge(page);
  await button(page, 'Enable drafts').click();
  await expect(button(page, 'Pause drafts')).toBeEnabled();
  install.tick();
  // The provider can see the request before the desk has recorded its result.
  await expect
    .poll(() => draftOutcome(install), {
      timeout: 60_000,
      intervals: [500, 1000, 2000],
    })
    .toBe('failed');
  expect(install.setup.attempts).toBe(1);
  // The local profile has saved the refusal. Force a previously connected
  // heartbeat to arrive first, as happens when a hold is restored on read.
  await install.db`update investigator_preferences set runner_state='online' where account_id=${install.account}`;
  const releaseStatus = Promise.withResolvers<void>();
  await page.route(
    '**/api/v1/chatgpt',
    async (route) => {
      await releaseStatus.promise;
      await route.continue();
    },
    { times: 1 }
  );
  try {
    await page.reload();
    await expect(panel(page).getByText('Checking connection...', { exact: true })).toBeVisible();
  } finally {
    releaseStatus.resolve();
  }
  await expect(panel(page)).toContainText('Your usage limit or reserve');
  await expect(panel(page)).toContainText('Holding your reserve');
  // A first read can also fail while another process owns the profile.
  // Retry must reread the heartbeat after it reopens the profile.
  await install.db`update investigator_preferences set runner_state='online' where account_id=${install.account}`;
  await page.route(
    '**/api/v1/chatgpt',
    (route) => route.fulfill({ status: 409, json: { error: { code: 'conflict' } } }),
    { times: 1 }
  );
  await page.reload();
  await expect(panel(page)).toContainText('The desk is busy updating this connection');
  await expect(panel(page)).not.toContainText('Your connection or usage settings changed');
  await panel(page).getByRole('button', { name: 'Retry', exact: true }).click();
  await expect(panel(page)).toContainText('Your usage limit or reserve');
  await expect(panel(page)).toContainText('Holding your reserve');
  await button(page, 'Pause drafts').click();
  await expect(panel(page)).toContainText('Drafts paused');
  install.setup.remaining = 80;
  await button(page, 'Retry connection').click();
  await expect(button(page, 'Enable drafts')).toBeEnabled();
  await expect(panel(page)).toContainText('Drafts paused');
  expect(install.setup.responses).toHaveLength(1);
  expect(install.setup.attempts).toBe(1);
});

test('distinguish a missing reserve from an explicit zero after saving managed limits', async ({
  page,
  install,
}) => {
  await visit(page, install);
  install.setup.auto = true;
  install.setup.remaining = 30;
  await start(page).click();
  await acknowledge(page);
  const meter = panel(page).getByRole('meter', { name: 'Reported Codex allowance' });
  await expect(meter).toHaveAttribute('aria-valuetext', '30% remaining. Reserve 25%.');
  const inspections = install.setup.inspections;
  await reserve(page).fill('36');
  await page.route('**/capabilities/investigator.limits', (route) => route.abort(), { times: 1 });
  await button(page, 'Save limits').click();
  await expect(panel(page)).toContainText('Your usage limits were saved.');
  const recovery = panel(page)
    .getByRole('alert')
    .filter({ hasText: 'Your usage limits were saved.' });
  await expect(recovery).toBeVisible();
  await expect(recovery).toContainText('Choose Check connection to reload your limits.');
  await expect(panel(page)).not.toContainText('The request failed');
  await expect(panel(page).getByText('Your usage limits were saved.', { exact: true })).toHaveCount(
    1
  );
  const privacy = panel(page).getByText('What your AI provider receives', { exact: true });
  await expect(privacy).toHaveCount(1);
  await expect(privacy).toBeVisible();
  await expect(panel(page)).toContainText('Your usage limit or reserve');
  await expect(reserve(page)).toHaveCount(0);
  await expect(panel(page)).not.toContainText('Reserve 0%');
  await expect(panel(page)).toContainText('Reserve unavailable');
  await expect(meter).toHaveCount(0);
  await expect(button(page, 'Retry connection')).toBeDisabled();
  await expect(model(page)).toBeDisabled();
  await fits(page);
  await button(page, 'Check connection').click();
  await expect(reserve(page)).toHaveValue('36');
  await expect(meter).toHaveAttribute('aria-valuetext', '30% remaining. Reserve 36%.');
  await expect(recovery).toHaveCount(0);
  await expect(meter.locator('..')).toHaveAttribute('data-held', 'true');
  await expect(button(page, 'Enable drafts')).toBeDisabled();
  await page.reload();
  await expect(reserve(page)).toHaveValue('36');
  await reserve(page).fill('0');
  await button(page, 'Save limits').click();
  await expect(meter).toHaveAttribute('aria-valuetext', '30% remaining. Reserve 0%.');
  await expect(meter.locator('..')).toHaveAttribute('data-held', 'false');
  await expect(button(page, 'Enable drafts')).toBeEnabled();
  expect(install.setup.inspections).toBe(inspections);
  expect(install.setup.attempts).toBe(0);
  expect(install.setup.responses).toHaveLength(0);
});

const usageRead = '**/capabilities/investigator.limits';
const usageWrite = '**/capabilities/investigator.configure';
const planRead = '**/api/v1/chatgpt';
const denied = { status: 403, json: { error: { code: 'forbidden' } } };

async function connected(page: Page, install: Install) {
  await visit(page, install);
  install.setup.auto = true;
  await start(page).click();
  await acknowledge(page);
}

test('replace a pause confirmation when another tab enables drafts before the read returns', async ({
  page,
  install,
  context,
}) => {
  await connected(page, install);
  await button(page, 'Enable drafts').click();
  await expect(button(page, 'Pause drafts')).toBeEnabled();
  const other = await context.newPage();
  const release = Promise.withResolvers<void>();
  await page.route(
    usageRead,
    async (route) => {
      await release.promise;
      await route.continue();
    },
    { times: 1 }
  );
  try {
    const pending = page.waitForRequest(usageRead);
    await button(page, 'Pause drafts').click();
    await pending;
    await expect(panel(page)).toContainText('New drafts paused.');
    await other.goto(install.origin + '/investigations');
    await button(other, 'Enable drafts').click();
    await expect(button(other, 'Pause drafts')).toBeEnabled();
  } finally {
    release.resolve();
    await other.close();
  }
  await expect(button(page, 'Pause drafts')).toBeEnabled();
  await expect(panel(page)).toContainText('Drafts enabled');
  await expect(panel(page)).not.toContainText('New drafts paused.');
  expect(install.setup.attempts).toBe(0);
});

test('ignore an old save response after a check loads a fresh form and a later edit fails', async ({
  page,
  install,
}) => {
  await connected(page, install);
  const first = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  let writes = 0;
  let checks = 0;
  page.on('request', (request) => {
    if (request.url().endsWith('/api/v1/chatgpt')) checks++;
  });
  await page.route(usageWrite, async (route) => {
    writes++;
    if (writes === 2) return route.fulfill({ status: 503, json: { error: { code: 'internal' } } });
    if (writes > 2) return route.continue();
    const response = await route.fetch({ maxRedirects: 0 });
    expect(response.ok()).toBe(true);
    first.resolve();
    await release.promise;
    await route.fulfill({ response });
  });
  const response = page.waitForResponse(
    (r) => r.url().endsWith('/investigator.configure') && r.ok()
  );
  try {
    await attempts(page).fill('6');
    await button(page, 'Save limits').click();
    await first.promise;
    await button(page, 'Check connection').click();
    await expect(attempts(page)).toBeEnabled();
    await expect(attempts(page)).toHaveValue('6');
    await attempts(page).fill('7');
    await button(page, 'Save limits').click();
    await expect(panel(page).getByRole('alert')).toContainText('The request failed');
  } finally {
    release.resolve();
  }
  await (await response).finished();
  // Wait for the delayed reply to reach the original click handler.
  await page.evaluate(
    () =>
      new Promise<void>((done) => requestAnimationFrame(() => requestAnimationFrame(() => done())))
  );
  await expect(button(page, 'Save limits')).toBeEnabled();
  await expect(panel(page)).not.toContainText('Your usage limits were saved.');
  await expect(attempts(page)).toHaveValue('7');
  await button(page, 'Save limits').click();
  await expect(panel(page)).toContainText('Your usage limits were saved.');
  await expect(attempts(page)).toBeEnabled();
  // One explicit check and one readback of the successful retry.
  expect(checks).toBe(2);
  await page.reload();
  await expect(attempts(page)).toHaveValue('7');
  expect(writes).toBe(3);
});

test('show an unavailable reserve after a failed check of collapsed settings', async ({
  page,
  install,
}) => {
  await connected(page, install);
  const disclosure = panel(page).getByText('What your AI provider receives', { exact: true });
  await button(page, 'Hide settings').click();
  await expect(disclosure).toBeHidden();
  await page.route(usageRead, (route) => route.abort(), { times: 1 });
  await button(page, 'Check connection').press('Enter');
  await expect(panel(page).getByRole('alert')).toContainText('Choose Check connection');
  await expect(panel(page).getByText('Reserve unavailable')).toBeVisible();
  await expect(disclosure).toBeVisible();
  await expect(reserve(page)).toHaveCount(0);
  await fits(page);
  await button(page, 'Check connection').press('Enter');
  await expect(button(page, 'Usage settings')).toBeVisible();
  await button(page, 'Usage settings').click();
  await expect(reserve(page)).toHaveValue('25');
  await expect(panel(page).getByRole('alert')).toHaveCount(0);
});

test('clear the first save confirmation when Check again cannot load the limits', async ({
  page,
  install,
}) => {
  await connected(page, install);
  const copied = 'Your usage limits were saved.';
  await attempts(page).fill('8');
  await page.route(planRead, (route) => route.abort(), { times: 1 });
  await page.route(usageRead, (route) => route.abort(), { times: 2 });
  await button(page, 'Save limits').click();
  const recovery = panel(page).getByRole('alert').filter({ hasText: 'Choose Check connection' });
  await expect(recovery).toContainText(copied);
  const failed = page.waitForEvent('requestfailed', (r) =>
    r.url().endsWith('/investigator.limits')
  );
  await button(page, 'Check again').press('Enter');
  await failed;
  await expect(recovery).toBeVisible();
  await expect(panel(page)).not.toContainText(copied);
  await button(page, 'Check connection').click();
  await expect(attempts(page)).toHaveValue('8');
  await expect(panel(page).getByRole('alert')).toHaveCount(0);
});

for (const phase of ['limits', 'status', 'reconciliation'] as const) {
  test(
    'drop obsolete settings when draft progress loses access during ' + phase,
    async ({ page, install }) => {
      const finish = Promise.withResolvers<void>();
      let refused = 0;
      try {
        await holdDraft(page, install, finish.promise);
        const path = phase === 'status' ? planRead : usageRead;
        let reads = 0;
        await page.route(path, async (route) => {
          if (++reads === (phase === 'reconciliation' ? 2 : 1)) {
            refused++;
            return route.fulfill(denied);
          }
          return route.continue();
        });
        if (phase !== 'limits') {
          finish.resolve();
          await expect.poll(() => draftOutcome(install)).toBe('failed');
        }
        const explanation =
          phase === 'status'
            ? 'Codex sign-in is unavailable here'
            : 'Your account is not allowed to do this.';
        await expect(panel(page).getByRole('alert').filter({ hasText: explanation })).toBeVisible({
          timeout: 15000,
        });
        await expect(panel(page)).not.toContainText('Usage could not refresh');
        await expect(attempts(page)).toHaveCount(0);
        await expect(panel(page).getByRole('meter')).toHaveCount(0);
        await expect(button(page, 'Pause drafts')).toHaveCount(0);
        await expect(button(page, 'Save limits')).toHaveCount(0);
        await expect(button(page, 'Check connection')).toBeEnabled();
        expect(refused).toBe(1);
      } finally {
        finish.resolve();
      }
      await expect.poll(() => draftOutcome(install)).toBe('failed');
      await button(page, 'Check connection').press('Enter');
      await expect(attempts(page)).toHaveValue('5');
      await expect(panel(page)).toContainText('Your usage limit or reserve');
      await expect(panel(page)).not.toContainText('not allowed');
      await expect(panel(page)).not.toContainText('unavailable here');
      expect(install.setup.attempts).toBe(1);
    }
  );
}

for (const replacement of [false, true]) {
  test(
    replacement
      ? 'withhold the old pairing until the new profile and its limits are confirmed'
      : 'withhold the old pairing when a background sign-out check cannot reload the grant',
    async ({ page, install, context }) => {
      const finish = Promise.withResolvers<void>();
      const reached = Promise.withResolvers<void>();
      const release = Promise.withResolvers<void>();
      const other = await context.newPage();
      try {
        await holdDraft(page, install, finish.promise);
        await page.route(
          planRead,
          async (route) => {
            reached.resolve();
            await release.promise;
            await route.continue();
          },
          { times: 1 }
        );
        finish.resolve();
        await expect.poll(() => draftOutcome(install)).toBe('failed');
        await reached.promise;
        await other.goto(install.origin + '/investigations');
        await button(other, 'Sign out of ChatGPT').click();
        await button(other, 'Confirm sign out').click();
        await expect(start(other)).toBeEnabled();
        if (replacement) {
          install.setup.remaining = 61;
          await start(other).click();
          await acknowledge(other);
          await expect(panel(other)).toContainText('61% remaining');
        } else {
          await page.route(usageRead, (route) => route.abort(), { times: 1 });
        }
        const inspections = install.setup.inspections;
        release.resolve();
        await expect(panel(page)).toContainText('Usage could not refresh', { timeout: 15000 });
        await expect(panel(page).getByText('Local runner', { exact: true })).toHaveCount(0);
        await expect(button(page, 'Disconnect')).toHaveCount(0);
        await expect(button(page, 'Pause drafts')).toHaveCount(0);
        await expect(attempts(page)).toHaveCount(0);
        if (replacement) {
          for (const retry of ['interrupted', 'denied']) {
            await page.route(
              planRead,
              (route) => (retry === 'denied' ? route.fulfill(denied) : route.abort()),
              { times: 1 }
            );
            const limits = page.waitForResponse(usageRead);
            await button(page, 'Check connection').press('Enter');
            expect(await (await limits).json()).toMatchObject({
              result: { linked: true, enabled: false },
            });
            await expect(button(page, 'Check connection')).toBeEnabled();
            await expect(panel(page)).toContainText(
              retry === 'denied' ? 'Check access' : 'could not check personal draft sign-in'
            );
            await expect(panel(page)).not.toContainText('80% remaining');
            await expect(button(page, 'Sign out of ChatGPT')).toHaveCount(0);
            await expect(model(page)).toHaveCount(0);
            await expect(attempts(page)).toHaveCount(0);
          }
        }
        await button(page, 'Check connection').press('Enter');
        if (replacement) {
          await expect(panel(page)).toContainText('61% remaining');
          await expect(button(page, 'Enable drafts')).toBeEnabled();
          await expect(panel(page)).toContainText('Drafts paused');
        } else {
          await expect(start(page)).toBeEnabled();
          await expect(panel(page)).toContainText('No ChatGPT plan connected');
        }
        await expect(panel(page)).not.toContainText('Usage could not refresh');
        expect(install.setup.inspections).toBe(inspections);
        expect(install.setup.logouts).toBe(1);
        expect(install.setup.attempts).toBe(1);
      } finally {
        finish.resolve();
        release.resolve();
        await other.close();
      }
    }
  );
}

// Keep transport uncertainty separate from explicit refusals and from
// receiving a successful save followed by an interrupted settings read.
for (const change of ['Enable drafts', 'Pause drafts'] as const) {
  test(
    'read saved settings once after losing the reply to ' + change,
    async ({ page, install }) => {
      await connected(page, install);
      const enabling = change === 'Enable drafts';
      if (!enabling) await button(page, 'Enable drafts').click();
      await expect(button(page, change)).toBeEnabled();
      const prior = install.actions.length;
      const inspections = install.setup.inspections;
      const pending = Promise.withResolvers<void>();
      let reads = 0;
      let writes = 0;
      await page.route(usageRead, async (route) => {
        reads++;
        if (reads === 1) await pending.promise;
        await route.continue();
      });
      await page.route(usageWrite, async (route) => {
        writes++;
        expect(route.request().postDataJSON()).toMatchObject({ enabled: enabling });
        expect((await route.fetch({ maxRetries: 0, maxRedirects: 0 })).ok()).toBe(true);
        await route.abort();
      });
      const check = button(page, 'Check connection');
      try {
        await button(page, change).press('Enter');
        await expect(panel(page)).toContainText('Checking saved settings');
        await expect(panel(page)).not.toContainText(enabling ? 'Drafts paused' : 'Drafts enabled');
        await expect(attempts(page)).toHaveCount(0);
        await expect(model(page)).toHaveCount(0);
        await expect(panel(page).getByRole('button', { disabled: false })).toHaveCount(0);
      } finally {
        pending.resolve();
      }
      await expect(panel(page)).toContainText(enabling ? 'Drafts enabled' : 'Drafts paused');
      await expect(panel(page)).toContainText('Check connection before making another change');
      await expect(check).toBeFocused();
      await expect(button(page, 'Save limits')).toHaveCount(0);
      await expect(button(page, enabling ? 'Pause drafts' : 'Enable drafts')).toHaveCount(0);
      await expect(panel(page)).not.toContainText('Drafts enabled for this account.');
      await fits(page);
      const [saved] =
        await install.db`select enabled from investigator_preferences where account_id=${install.account}`;
      expect(saved?.enabled).toBe(enabling);
      expect([
        writes,
        reads,
        install.actions.length - prior,
        install.setup.inspections - inspections,
      ]).toEqual([1, 1, 0, 0]);
      await check.press('Enter');
      await expect(button(page, enabling ? 'Pause drafts' : 'Enable drafts')).toBeEnabled();
      await expect(check).toBeFocused();
      expect(install.actions.slice(prior)).toEqual(['status']);
      expect([writes, reads, install.setup.attempts]).toEqual([1, 2, 0]);
      await page.reload();
      await expect(button(page, enabling ? 'Pause drafts' : 'Enable drafts')).toBeEnabled();
      expect(writes).toBe(1);
    }
  );
}

test('a lost enable reply and unavailable reads never show old controls', async ({
  page,
  install,
}) => {
  await connected(page, install);
  await expect(button(page, 'Enable drafts')).toBeEnabled();
  const prior = install.actions.length;
  let writes = 0;
  let reads = 0;
  await page.route(usageWrite, async (r) => {
    writes++;
    expect((await r.fetch({ maxRetries: 0 })).ok()).toBe(true);
    await r.abort();
  });
  await page.route(usageRead, async (r) => {
    reads++;
    if (reads === 1) return r.abort();
    if (reads === 2) return r.fulfill(denied);
    return r.continue();
  });
  const check = button(page, 'Check connection');
  const hidden = async () => {
    await expect(attempts(page)).toHaveCount(0);
    await expect(model(page)).toHaveCount(0);
    await expect(panel(page)).not.toContainText('Drafts paused');
    await expect(panel(page)).not.toContainText('Drafts enabled');
    await expect(panel(page).getByRole('button')).toHaveCount(1);
    await expect(check).toBeEnabled();
    await fits(page);
  };
  await button(page, 'Enable drafts').click();
  await expect(panel(page).getByRole('alert')).toContainText('could not confirm');
  await hidden();
  expect([writes, reads, install.actions.length - prior]).toEqual([1, 1, 0]);
  await page.route(planRead, (r) => r.abort(), { times: 1 });
  await check.press('Enter');
  await expect(panel(page).getByRole('alert')).toContainText(
    'could not check personal draft sign-in'
  );
  await hidden();
  expect(reads).toBe(1);
  await check.press('Enter');
  await expect(panel(page).getByRole('alert')).toContainText('access');
  await hidden();
  expect(reads).toBe(2);
  await page.route(
    planRead,
    async (route) => {
      const response = await route.fetch({ maxRetries: 0 });
      const status = planResult.parse(await response.json());
      return route.fulfill({ json: { ...status, notice: 'changed' } });
    },
    { times: 1 }
  );
  await check.press('Enter');
  await expect(panel(page).getByRole('alert')).toContainText(
    'could not check your draft connection'
  );
  await hidden();
  expect(reads).toBe(2);
  await check.press('Enter');
  await expect(button(page, 'Pause drafts')).toBeEnabled();
  await expect(panel(page).getByRole('alert')).toHaveCount(0);
  expect([writes, reads, install.setup.attempts]).toEqual([1, 3, 0]);
});

test('a lost request that never arrived cannot confirm unchanged draft settings', async ({
  page,
  install,
}) => {
  await connected(page, install);
  let writes = 0,
    reads = 0;
  await page.route(usageRead, (r) => {
    reads++;
    return r.continue();
  });
  await page.route(usageWrite, (r) => {
    writes++;
    return r.abort();
  });
  await button(page, 'Enable drafts').click();
  await expect(panel(page).getByRole('alert')).toContainText('could not confirm');
  await expect(panel(page)).not.toContainText('Drafts enabled');
  await expect(panel(page)).not.toContainText('Drafts paused');
  await expect(panel(page).getByRole('button')).toHaveCount(1);
  await button(page, 'Check connection').press('Enter');
  await expect(button(page, 'Enable drafts')).toBeEnabled();
  expect([writes, reads, install.setup.attempts]).toEqual([1, 2, 0]);
});

import { createHash } from 'node:crypto';
import { mkdtemp, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { test, expect } from './desk.js';
import { call, pairFixture, seedCase, demoDraft } from './investigator-fixture.js';
import { openDirectory } from './screens.js';
import { createGrant, pairComputer } from '../scripts/pair-computer.js';

test('set limits, handle invalid values, save and recover after a failed request', async ({
  desk,
  page,
}) => {
  await page.goto(desk.origin + '/investigations');
  const attempts = page.getByLabel('Draft attempts per 24 hours');
  const reserve = page.getByLabel('Keep available (%)');
  const save = page.getByRole('button', { name: 'Save limits' });
  await expect(attempts).toHaveValue('5');
  await expect(reserve).toHaveValue('25');
  await attempts.fill('0');
  await expect(save).toBeDisabled();
  await expect(page.getByText('Use a whole number within each range.')).toBeVisible();
  await attempts.fill('101');
  await expect(save).toBeDisabled();
  await attempts.fill('3');
  await reserve.fill('96');
  await expect(save).toBeDisabled();
  await reserve.fill('33.5');
  await expect(save).toBeDisabled();
  await page.getByRole('button', { name: 'Discard edits' }).click();
  await expect(attempts).toHaveValue('5');
  await expect(reserve).toHaveValue('25');
  await attempts.fill('4');
  await reserve.fill('36');
  await page.route(
    '**/api/v1/capabilities/investigator.configure',
    (r) => r.fulfill({ status: 503, json: { error: { code: 'internal' } } }),
    { times: 1 }
  );
  await save.click();
  await expect(
    page.getByRole('region', { name: 'My draft usage' }).getByRole('alert')
  ).toBeVisible();
  await save.click();
  await expect(page.getByText('Your usage limits were saved.')).toBeVisible();
  await expect(attempts).toBeEnabled();
  await attempts.fill('6');
  await page.route(
    '**/api/v1/capabilities/investigator.configure',
    (r) => r.fulfill({ status: 503, json: { error: { code: 'internal' } } }),
    { times: 1 }
  );
  await save.click();
  await expect(
    page.getByRole('region', { name: 'My draft usage' }).getByRole('alert')
  ).toContainText('The request failed');
  await expect(page.getByText('Your usage limits were saved.')).toHaveCount(0);
  await expect(attempts).toHaveValue('6');
  await expect(save).toBeEnabled();
  await page.reload();
  await expect(attempts).toHaveValue('4');
  await expect(reserve).toHaveValue('36');
  await page.getByText('Connect this computer', { exact: true }).click();
  await expect(page.getByText(/pnpm investigator --connect --provider openrouter/)).toBeVisible();
  await page.getByLabel('Personal draft provider').selectOption('anthropic');
  await page.getByLabel('Model (optional)').fill('anthropic/claude-sonnet-5.5');
  await expect(
    page.getByText(
      /pnpm investigator --connect --provider anthropic --model anthropic\/claude-sonnet-5\.5/
    )
  ).toBeVisible();
  await page.getByLabel('Personal draft provider').selectOption('ollama');
  await expect(page.getByText(/pnpm investigator --connect --provider ollama/)).toBeVisible();
  await expect(page.getByRole('link', { name: 'Model providers' })).toHaveAttribute(
    'href',
    '/models'
  );
  await expect(page.getByText(/No investigations yet/)).toBeVisible();
  await page.getByLabel('Awaiting decision only').check();
  await expect(page.getByText('No drafts need a decision.')).toBeVisible();
  await page.getByRole('button', { name: 'Check connection' }).click();
  await expect(page.getByText('No computer paired')).toBeVisible();
});

test('confirm a single-use local pairing in a real browser with only a public verifier', async ({
  page,
  desk,
}, info) => {
  const live = process.env.PANOPTES_TEST_CODEX_LOGIN === '1' && info.project.name === 'desktop';
  test.setTimeout(live ? 320000 : 50000);
  const temp = await mkdtemp(join(tmpdir(), 'paired-desk-'));
  const stop = new AbortController();
  try {
    const buttons = (name: string) => page.getByRole('button', { name, exact: true });
    let browserDone: Promise<void> | undefined;
    const task = pairComputer(
      desk.origin,
      stop.signal,
      (address) => {
        const label = createHash('sha256')
          .update(new URL(address).hash.slice('#connect='.length).split('.')[0] ?? '')
          .digest('hex')
          .slice(0, 6)
          .toUpperCase();
        browserDone = (async () => {
          await page.goto(address);
          await expect(page).toHaveURL(desk.origin + '/investigations');
          const field = page.getByLabel('Confirmation label from this computer');
          const login = buttons('Confirm pairing');
          await expect(login).toBeDisabled();
          await field.fill('123');
          await expect(login).toBeDisabled();
          await field.fill(label === 'AAAAAA' ? 'BBBBBB' : 'AAAAAA');
          await login.click();
          await expect(page.getByText(/Check the confirmation label/)).toBeVisible();
          await field.fill(label.toLowerCase());
          await expect(field).toHaveValue(label);
          await login.click();
        })();
        return browserDone;
      },
      temp
    );
    const saved = await task;
    await browserDone;
    expect((await stat(saved)).mode & 0o777).toBe(0o600);
    await expect(page.getByText('Drafts paused', { exact: true })).toBeVisible();
    await expect(buttons('Enable drafts')).toBeDisabled();
    if (live) {
      const once = async () =>
        promisify(execFile)(
          process.execPath,
          ['--import', 'tsx', 'scripts/investigator.ts', '--once'],
          {
            env: {
              ...process.env,
              PANOPTES_INVESTIGATOR_ORIGIN: desk.origin,
              PANOPTES_INVESTIGATOR_DIR: temp,
            },
            timeout: 190000,
          }
        );
      expect((await once()).stdout).toContain('Drafts paused');
      await buttons('Check connection').click();
      await expect(buttons('Enable drafts')).toBeEnabled();
      await page.getByLabel('Draft attempts per 24 hours').fill('1');
      await page.getByLabel('Keep available (%)').fill('0');
      await buttons('Save limits').click();
      await expect(page.getByText('Your usage limits were saved.')).toBeVisible();
      await seedCase(desk.app);
      await buttons('Enable drafts').click();
      await expect(buttons('Pause drafts')).toBeVisible();
      const reply = await once();
      expect(reply.stdout).toContain('Investigation draft');
      await buttons('Refresh').click();
      await buttons('Check connection').click();
      await expect(page.getByText('Daily limit reached')).toBeVisible();
      await expect(buttons('Record verdict')).toBeVisible();
      await buttons('Dismiss draft').click();
      await expect(page.getByText('Draft dismissed. The case is unchanged.')).toBeVisible();
      expect((await once()).stdout).toContain('personal limit reached');
      await buttons('Pause drafts').click();
      await expect(buttons('Enable drafts')).toBeVisible();
    }
    await buttons('Disconnect').click();
    await buttons('Cancel').click();
    await buttons('Disconnect').click();
    await buttons('Confirm disconnect').click();
    await expect(page.getByText('No computer paired')).toBeVisible();
    await page.reload();
    await expect(page.getByText('No computer paired')).toBeVisible();
  } finally {
    stop.abort();
    await rm(temp, { recursive: true, force: true });
  }
});

test('prioritize drafts after first use, with accessible settings and editable limits', async ({
  page,
  desk,
}) => {
  const { actor, revision } = await pairFixture(desk.app, desk.accountId, new Date());
  await call(desk.app, actor, 'sync', { state: 'online' });
  await seedCase(desk.app);
  await demoDraft(desk.app, actor, revision);
  await page.goto(desk.origin + '/investigations');
  const button = (name: string) => page.getByRole('button', { name, exact: true });
  await expect(
    page.getByRole('progressbar', { name: 'Draft attempts in 24 hours' })
  ).toHaveAttribute('value', '1');
  await expect(button('Record verdict')).toBeVisible();
  await expect(page.getByText('1 draft on this page', { exact: false })).toBeVisible();
  await button('Usage settings').press('Enter');
  const field = page.getByLabel('Draft attempts per 24 hours');
  await field.fill('7');
  await button('Hide settings').click();
  await expect(field).toBeHidden();
  await button('Usage settings').click();
  await expect(field).toHaveValue('7');
  await button('Save limits').click();
  await expect(page.getByText('Your usage limits were saved.')).toBeVisible();
  await page.reload();
  await expect(page.getByRole('progressbar')).toHaveAttribute('max', '7');
});

test('cancel pairing, pause, resume and disconnect a paired runner', async ({ page, desk }) => {
  const now = new Date();
  const { actor } = await pairFixture(desk.app, desk.accountId, now);
  await call(desk.app, actor, 'sync', { state: 'online' }, now);
  await page.goto(desk.origin + '/investigations#connect=' + 'a'.repeat(64) + '.Example1.49999');
  await page.getByRole('button', { name: 'Cancel pairing' }).click();
  await expect(page.getByLabel('Confirmation label from this computer')).toHaveCount(0);
  await page.getByText('Reconnect or move to another computer').click();
  await expect(page.getByText(/pnpm investigator --watch/)).toBeVisible();
  const attempts = page.getByLabel('Draft attempts per 24 hours');
  await attempts.fill('0');
  await page.getByRole('button', { name: 'Pause drafts' }).click();
  await expect(
    page.getByText('New drafts paused. An active draft may still finish.')
  ).toBeVisible();
  await expect(attempts).toHaveValue('5');
  await attempts.fill('4');
  await expect(page.getByRole('button', { name: 'Enable drafts' })).toBeDisabled();
  await page.getByRole('button', { name: 'Discard edits' }).click();
  await page.getByRole('button', { name: 'Enable drafts' }).click();
  await expect(page.getByText('Drafts enabled for this account.')).toBeVisible();
  await page.reload();
  await expect(page.getByRole('button', { name: 'Pause drafts' })).toBeVisible();
  await page.getByRole('button', { name: 'Disconnect' }).click();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await page.getByRole('button', { name: 'Disconnect' }).click();
  await page.getByRole('button', { name: 'Confirm disconnect' }).click();
  await expect(page.getByText('No computer paired')).toBeVisible();
  await expect(call(desk.app, actor, 'sync', { state: 'online' })).rejects.toMatchObject({
    code: 'forbidden',
  });
});
test('walk detailed evidence, accept, dismiss, request another draft and protect changed evidence', async ({
  page,
  desk,
}) => {
  const now = new Date();
  const { actor, revision } = await pairFixture(desk.app, desk.accountId, now);
  await seedCase(desk.app, 'First case', now);
  await demoDraft(desk.app, actor, revision, now);
  const stale = await seedCase(desk.app, 'Changed case', now);
  await demoDraft(desk.app, actor, revision, now);
  const last = await seedCase(desk.app, 'Last case', now);
  await demoDraft(desk.app, actor, revision, now);
  await page.goto(desk.origin + '/investigations');
  const card = (title: string) => page.getByRole('article').filter({ hasText: title });
  await card('First case')
    .getByText(/Evidence \(/)
    .click();
  await expect(card('First case').getByText('Failure', { exact: true })).toBeVisible();
  await card('First case').getByRole('button', { name: 'Record verdict' }).click();
  await expect(page.getByText('Verdict and note recorded. The case remains open.')).toBeVisible();
  await desk.app`update cases set severity='critical' where id=${stale}`;
  await card('Changed case').getByRole('button', { name: 'Record verdict' }).click();
  await expect(page.getByText(/Case evidence changed/)).toBeVisible();
  await card('Last case').getByRole('button', { name: 'Dismiss draft' }).click();
  await expect(page.getByText('Draft dismissed. The case is unchanged.')).toBeVisible();
  await card('Last case').getByRole('link').click();
  await expect(page).toHaveURL(desk.origin + '/cases/' + last);
  const request = page.getByRole('button', { name: 'Request investigation' });
  await request.click();
  await expect(page.getByText('Investigation queued.')).toBeVisible();
  await request.click();
  await expect(page.getByText('An investigation is already queued or running.')).toBeVisible();
  await page.getByRole('link', { name: 'Review drafts' }).click();
  await expect(page.getByText(/1 queued cases?/)).toBeVisible();
  await page.getByLabel('Awaiting decision only').check();
  await expect(page.getByText('No drafts need a decision.')).toBeVisible();
  await page.getByLabel('Awaiting decision only').uncheck();
  await expect(card('First case')).toBeVisible();
  expect((await desk.app`select count(*)::int as n from cases where status='closed'`)[0]?.n).toBe(
    0
  );
  expect(await page.locator('body').evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true);
});
test('pages through older runs and back without duplication', async ({ page, desk }) => {
  const now = new Date();
  const { actor, revision } = await pairFixture(desk.app, desk.accountId, now, {
    attempt_limit: 30,
  });
  for (let i = 0; i < 26; i++) {
    const clock = new Date(now.getTime() - 30000 + i * 1000);
    await seedCase(desk.app, 'History ' + i, clock);
    await demoDraft(desk.app, actor, revision, clock);
  }
  await page.goto(desk.origin + '/investigations');
  await expect(page.getByRole('article')).toHaveCount(25);
  await expect(page.getByRole('link', { name: 'History 25' })).toBeVisible();
  await page.getByRole('button', { name: 'Older runs' }).click();
  await expect(page.getByRole('article')).toHaveCount(1);
  await expect(page.getByRole('link', { name: 'History 0', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Newer runs' }).click();
  await expect(page.getByRole('article')).toHaveCount(25);
});

test('keep a hidden edit and recover the saved limit when its first readback fails', async ({
  page,
  desk,
}) => {
  await page.goto(desk.origin + '/investigations');
  const limit = page.getByLabel('Draft attempts per 24 hours');
  const panel = page.getByRole('region', { name: 'My draft usage' });
  const action = (name: string) => panel.getByRole('button', { name, exact: true });
  await expect(panel.getByText(/relevant case evidence/)).toBeVisible();
  await expect(panel.getByText(/excludes unrelated records/)).toBeVisible();
  const reserve = page.getByLabel('Keep available (%)');
  let writes = 0;
  page.on('request', (r) => {
    if (r.url().endsWith('/capabilities/investigator.configure')) writes++;
  });
  await limit.fill('12');
  await reserve.fill('36');
  await action('Hide settings').click();
  await expect(limit).toBeHidden();
  await action('Usage settings').click();
  await expect(limit).toHaveValue('12');
  await expect(reserve).toHaveValue('36');
  const limits = '**/capabilities/investigator.limits';
  const read = Promise.withResolvers<void>();
  await page.route(
    limits,
    async (r) => {
      await read.promise;
      await r.abort();
    },
    { times: 2 }
  );
  try {
    const pending = page.waitForRequest(limits);
    await action('Save limits').click();
    await pending;
    await expect(panel).toContainText('Your usage limits were saved.');
    await expect(limit).toBeDisabled();
    await expect(action('Save limits')).toBeDisabled();
    await expect(action('Discard edits')).toBeDisabled();
  } finally {
    read.resolve();
  }
  const recovery = panel.getByRole('alert');
  await expect(recovery).toContainText('Your usage limits were saved.');
  await expect(recovery).toContainText('Choose Check connection to reload your limits.');
  await expect(panel).not.toContainText('The request failed');
  await expect(panel.getByText('Your usage limits were saved.', { exact: true })).toHaveCount(1);
  await expect(limit).toHaveCount(0);
  await expect(action('Discard edits')).toHaveCount(0);
  const retry = page.waitForEvent('requestfailed', (r) =>
    r.url().endsWith('/capabilities/investigator.limits')
  );
  await action('Check connection').click();
  await retry;
  await expect(recovery).toContainText('Choose Check connection to reload your limits.');
  await expect(recovery).not.toContainText('Your usage limits were saved.');
  await expect(limit).toHaveCount(0);
  await action('Check connection').click();
  await expect(limit).toHaveValue('12');
  await expect(reserve).toHaveValue('36');
  await expect(panel.getByRole('alert')).toHaveCount(0);
  await expect(action('Save limits')).toBeDisabled();
  await page.reload();
  await expect(limit).toHaveValue('12');
  await expect(reserve).toHaveValue('36');
  expect(writes).toBe(1);
});

test('drop an unsaved limit if the connection check loses access', async ({ page, desk }) => {
  await page.goto(desk.origin + '/investigations');
  const limit = page.getByLabel('Draft attempts per 24 hours');
  const panel = page.getByRole('region', { name: 'My draft usage' });
  const check = panel.getByRole('button', { name: 'Check connection', exact: true });
  await expect(limit).toHaveValue('5');
  await limit.fill('23');
  await page.route(
    '**/capabilities/investigator.limits',
    (r) => r.fulfill({ status: 403, json: { error: { code: 'forbidden' } } }),
    { times: 1 }
  );
  await check.click();
  await expect(panel.getByRole('alert')).toContainText('Your account is not allowed to do this.');
  await expect(panel).not.toContainText('Your usage limits were saved.');
  await expect(limit).toHaveCount(0);
  await expect(panel.getByRole('button', { name: 'Save limits' })).toHaveCount(0);
  await check.click();
  await expect(limit).toHaveValue('5');
  await expect(panel.getByRole('alert')).toHaveCount(0);
});

for (const reply of [
  'unreadable success',
  'gateway timeout',
  'JSON timeout',
  'unchanged revision',
] as const) {
  test(
    'confirm saved member limits after a response with ' + reply + ' without repeating the write',
    async ({ desk, page }) => {
      await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
      await page.goto(desk.origin + '/investigations');
      const usage = page.getByRole('region', { name: 'My draft usage' });
      const action = (name: string) => usage.getByRole('button', { name, exact: true });
      const cap = usage.getByLabel('Draft attempts per 24 hours');
      const reserve = usage.getByLabel('Keep available (%)');
      await cap.fill('1');
      await reserve.fill('95');
      let writes = 0,
        reads = 0;
      await page.route('**/capabilities/investigator.limits', (r) => {
        reads++;
        return r.continue();
      });
      await page.route('**/capabilities/investigator.configure', async (r) => {
        writes++;
        expect((await r.fetch({ maxRetries: 0 })).ok()).toBe(true);
        if (reply === 'JSON timeout')
          return r.fulfill({ status: 504, json: { error: { code: 'gateway_timeout' } } });
        if (reply === 'unchanged revision') return r.fulfill({ json: { result: { revision: 0 } } });
        await r.fulfill({
          status: reply === 'unreadable success' ? 200 : 504,
          contentType: 'text/plain',
          body: 'untrusted diagnostic detail',
        });
      });
      await action('Save limits').press('Enter');
      await expect(usage.getByRole('alert')).toContainText('1 attempt per 24 hours. Reserve 95%.');
      await expect(usage).not.toContainText('untrusted diagnostic detail');
      await expect(usage).not.toContainText('Your usage limits were saved.');
      await expect(cap).toHaveCount(0);
      expect([writes, reads]).toEqual([1, 1]);
      await action('Check connection').press('Enter');
      await expect(cap).toHaveValue('1');
      await expect(reserve).toHaveValue('95');
      await expect(action('Save limits')).toBeDisabled();
      await page.reload();
      await expect(cap).toHaveValue('1');
      await expect(reserve).toHaveValue('95');
      expect(writes).toBe(1);
    }
  );
}

test('recover a disconnected computer after a lost reply without repeating the request', async ({
  desk,
  page,
}) => {
  const { actor } = await pairFixture(desk.app, desk.accountId, new Date());
  await call(desk.app, actor, 'sync', { state: 'online' });
  await page.goto(desk.origin + '/investigations');
  const usage = page.getByRole('region', { name: 'My draft usage' });
  const action = (name: string) => usage.getByRole('button', { name, exact: true });
  await action('Disconnect').click();
  let writes = 0;
  await page.route('**/capabilities/investigator.configure', async (r) => {
    writes++;
    expect((await r.fetch({ maxRetries: 0 })).ok()).toBe(true);
    await r.abort();
  });
  await page
    .getByRole('dialog')
    .getByRole('button', { name: 'Confirm disconnect', exact: true })
    .click();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(usage.getByRole('alert')).toContainText('Drafts paused');
  await expect(action('Disconnect')).toHaveCount(0);
  await expect(action('Check connection')).toBeFocused();
  await action('Check connection').press('Enter');
  await expect(usage).toContainText('No computer paired');
  await expect(action('Enable drafts')).toHaveCount(0);
  const [state] =
    await desk.app`select enabled,paired_id is null as removed from investigator_preferences where account_id=${desk.accountId}`;
  expect(state).toEqual({ enabled: false, removed: true });
  expect(writes).toBe(1);
});

test('honor a second tab after an interrupted pause on a paired computer', async ({
  desk,
  page,
  context,
}) => {
  const { actor } = await pairFixture(desk.app, desk.accountId, new Date());
  await call(desk.app, actor, 'sync', { state: 'online' });
  await page.goto(desk.origin + '/investigations');
  const usage = page.getByRole('region', { name: 'My draft usage' });
  const action = (name: string) => usage.getByRole('button', { name, exact: true });
  await expect(action('Pause drafts')).toBeEnabled();
  const other = await context.newPage();
  const release = Promise.withResolvers<void>();
  const committed = Promise.withResolvers<void>();
  let writes = 0;
  try {
    await page.route('**/capabilities/investigator.configure', async (r) => {
      writes++;
      expect((await r.fetch({ maxRetries: 0 })).ok()).toBe(true);
      committed.resolve();
      await release.promise;
      await r.abort();
    });
    await action('Pause drafts').click();
    await expect(action('Pause drafts')).toHaveAttribute('aria-busy', 'true');
    await action('Hide settings').click();
    await committed.promise;
    await other.goto(desk.origin + '/investigations');
    await other.getByRole('button', { name: 'Enable drafts' }).click();
    await expect(other.getByRole('button', { name: 'Pause drafts' })).toBeEnabled();
  } finally {
    release.resolve();
    await other.close();
  }
  await expect(usage.getByRole('alert')).toContainText('Drafts enabled');
  await expect(usage).not.toContainText('New drafts paused.');
  await action('Check connection').click();
  await expect(action('Pause drafts')).toBeEnabled();
  expect(writes).toBe(1);
});

for (const route of ['stay', 'leave before success', 'leave before loss'] as const)
  test(`unreadable pairing reply and navigation never complete a local sign-in by inference · ${route}`, async ({
    page,
    desk,
  }) => {
    const { fingerprint, prefix, code } = createGrant();
    const panel = page.getByRole('region', { name: 'My draft usage' });
    let writes = 0,
      callbacks = 0;
    const committed = Promise.withResolvers<void>(),
      release = Promise.withResolvers<void>();
    await page.route('http://127.0.0.1:44001/**', (r) => {
      callbacks++;
      return r.abort();
    });
    await page.goto(
      desk.origin + '/investigations#connect=' + [fingerprint, prefix, 44001].join('.')
    );
    const field = page.getByLabel('Confirmation label from this computer');
    await field.fill(code);
    await page.route('**/capabilities/investigator.configure', async (r) => {
      writes++;
      const response = await r.fetch({ maxRetries: 0 });
      expect(response.ok()).toBe(true);
      committed.resolve();
      await release.promise;
      if (route === 'leave before success') await r.fulfill({ response });
      else await r.abort();
    });
    const settled =
      route === 'leave before success'
        ? page.waitForEvent('requestfinished', (req) =>
            req.url().endsWith('/investigator.configure')
          )
        : page.waitForEvent('requestfailed', (req) =>
            req.url().endsWith('/investigator.configure')
          );
    try {
      await panel.getByRole('button', { name: 'Confirm pairing' }).click();
      await committed.promise;
      await expect(panel.getByRole('button', { name: 'Check connection' })).toBeDisabled();
      if (route !== 'stay') {
        await openDirectory(page);
        await page
          .getByRole('dialog', { name: 'Find a page' })
          .getByRole('option', { name: 'Rundown', exact: true })
          .click();
        await expect(page.getByRole('heading', { level: 1, name: 'Rundown' })).toBeVisible();
      }
    } finally {
      release.resolve();
    }
    await settled;
    if (route === 'stay') {
      await expect(panel.getByRole('alert')).toContainText('Restart pairing');
      await expect(field).toHaveCount(0);
      await panel.getByRole('button', { name: 'Check connection' }).press('Enter');
    } else {
      await page.evaluate(
        () =>
          new Promise<void>((done) =>
            requestAnimationFrame(() => requestAnimationFrame(() => done()))
          )
      );
      expect(callbacks).toBe(0);
      await page.goBack();
    }
    await expect(panel.getByText('Offline', { exact: true })).toBeVisible();
    await expect(panel.getByRole('button', { name: 'Enable drafts' })).toBeDisabled();
    await expect(field).toHaveCount(0);
    await expect(page).toHaveURL(desk.origin + '/investigations');
    expect([writes, callbacks]).toEqual([1, 0]);
  });

test('leave an interrupted limits read and return to the persisted settings without replay', async ({
  page,
  desk,
}) => {
  const origin = desk.origin;
  await page.goto(origin + '/investigations');
  const cap = page.getByLabel('Draft attempts per 24 hours');
  await cap.fill('7');
  let writes = 0;
  const release = Promise.withResolvers<void>();
  await page.route('**/capabilities/investigator.configure', async (r) => {
    writes++;
    expect((await r.fetch({ maxRetries: 0 })).ok()).toBe(true);
    await r.abort();
  });
  await page.route(
    '**/capabilities/investigator.limits',
    async (r) => {
      await release.promise;
      await r.abort();
    },
    { times: 1 }
  );
  try {
    const pending = page.waitForRequest('**/capabilities/investigator.limits');
    await page.getByRole('button', { name: 'Save limits' }).click();
    await pending;
    await expect(page.getByText('Checking saved settings...')).toBeVisible();
    await page.goto(origin + '/');
    await expect(page.getByRole('heading', { name: 'Rundown', level: 1 })).toBeVisible();
  } finally {
    release.resolve();
  }
  await page.goBack();
  await expect(cap).toHaveValue('7');
  await expect(page.getByText('Checking saved settings...')).toHaveCount(0);
  expect(writes).toBe(1);
});

import { randomUUID } from 'node:crypto';
import path from 'node:path';
import type { Page } from '@playwright/test';
import type { Sql } from '@panoptes/db';
import { startServer } from '../apps/api/src/server.js';
import { forward } from './access-forward.js';
import { expect, test as base } from './desk.js';

const origin = 'https://desk.example.test';
const operator = 'operator@example.test';
const other = 'reviewer@example.test';
const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true });
const heading = (page: Page, name: string) => page.getByRole('heading', { name, exact: true });
const fits = () => document.documentElement.scrollWidth <= window.innerWidth + 1;

type Shared = {
  db: Sql;
  identify: (email: typeof operator | typeof other) => void;
  openings: () => number;
  holdOpening: (wait: () => Promise<void>) => void;
  holdRefusal: (wait: () => Promise<void>) => void;
};

const test = base.extend<{ shared: Shared }>({
  shared: async ({ runJourney, context }, use) => {
    await runJourney(async (db, owner) => {
      await db`insert into accounts(email,display_name,role) values (${operator},'Test operator','admin')`;
      let openingCount = 0;
      let hold: (() => Promise<void>) | undefined;
      let identity = 'operator';
      let refuse: (() => Promise<void>) | undefined;
      const issuedAt = new Date();
      const server = await startServer({
        db,
        port: 0,
        hostname: '127.0.0.1',
        publicUrl: origin,
        siteDir: path.resolve('apps/site/dist'),
        log: () => {},
        cloudflare: {
          verify(assertion) {
            if (assertion !== 'operator' && assertion !== 'reviewer') return Promise.resolve(null);
            return Promise.resolve({
              subject: assertion,
              email: assertion === 'operator' ? operator : other,
              issuedAt,
              expiresAt: new Date(issuedAt.getTime() + 3_600_000),
            });
          },
        },
      });
      const errors: string[] = [];
      context.on('weberror', (failure) => errors.push(failure.error().name));
      try {
        await context.route('**/*', async (route) => {
          const url = new URL(route.request().url());
          if (url.origin !== origin) {
            errors.push('Unexpected origin');
            return route.abort();
          }
          if (url.pathname === '/cdn-cgi/access/logout')
            return route.fulfill({ contentType: 'text/html', body: '<h1>Left Access</h1>' });
          if (url.pathname === '/api/v1/session/access') {
            openingCount++;
            const paused = hold;
            hold = undefined;
            await paused?.();
          }
          return forward(route, server.port, identity, async (status) => {
            if (status !== 401 || url.pathname !== '/api/v1/session' || !refuse) return;
            const pending = refuse;
            refuse = undefined;
            await pending();
          });
        });
        await use({
          db: owner,
          identify: (email) => {
            identity = email === operator ? 'operator' : 'reviewer';
          },
          openings: () => openingCount,
          holdRefusal: (wait) => {
            refuse = wait;
          },
          holdOpening: (wait) => {
            hold = wait;
          },
        });
        expect(errors).toEqual([]);
      } finally {
        try {
          await context.close();
        } finally {
          await server.stop(1_000);
        }
      }
    });
  },
});

test('Access keeps a deep link and one session, and team changes never issue links', async ({
  page,
  shared,
}) => {
  await page.goto(origin + '/people?discard=1#unused');
  await expect(heading(page, 'Team access')).toBeVisible();
  await expect(page).toHaveURL(origin + '/people');
  await page.reload();
  await expect(heading(page, 'Test operator (you)')).toBeVisible();
  expect(
    await shared.db`select 1 from sessions where access_subject_hash is not null`
  ).toHaveLength(1);
  expect(await shared.db`select 1 from audit_log where capability='auth.signin'`).toHaveLength(1);
  await button(page, 'Add person').click();
  const dialog = page.getByRole('dialog');
  await expect(dialog).toContainText('Cloudflare Access');
  await expect(dialog).not.toContainText('sign-in link');
  await dialog.getByLabel('Full name').fill('Test reviewer');
  await dialog.getByLabel('Email address').fill(other);
  await button(page, 'Create account').click();
  await expect(heading(page, 'Test reviewer')).toBeVisible();
  await expect(page.getByText(/Added Test reviewer/)).toContainText('Cloudflare Access');
  await expect(button(page, 'Create sign-in link')).toHaveCount(0);
  for (const [action, next] of [
    ['Make administrator', 'Make member'],
    ['Suspend access', 'Restore access'],
    ['Restore access', 'Make member'],
  ] as const) {
    await button(page, `${action} for Test reviewer`).click();
    await expect(dialog).toContainText(
      action === 'Restore access' ? 'Cloudflare Access' : 'external access gateway policy'
    );
    await expect(dialog).not.toContainText('sign-in link');
    await dialog.getByRole('button', { name: action, exact: true }).click();
    await expect(button(page, `${next} for Test reviewer`)).toBeVisible();
  }
  await expect(page.getByText(/Access restored for Test reviewer/)).toContainText(
    'Cloudflare Access'
  );
  await expect(button(page, 'Create sign-in link')).toHaveCount(0);
  expect(await shared.db`select 1 from signin_links`).toHaveLength(0);
  await expect.poll(() => page.evaluate(fits)).toBe(true);
});

test('unregistered and suspended accounts stay out, then Retry restores only the permitted role', async ({
  page,
  shared,
}) => {
  if (page.viewportSize()?.width === 390) await page.setViewportSize({ width: 320, height: 520 });
  shared.identify(other);
  await page.goto(origin + '/people');
  await expect(heading(page, 'Workspace access denied')).toBeVisible();
  await expect(button(page, 'Copy access request')).toHaveCount(0);
  await expect(button(page, 'Sign out of Cloudflare Access')).toHaveAccessibleDescription(
    /other Cloudflare Access sessions/
  );
  expect(await shared.db`select 1 from accounts`).toHaveLength(1);
  await expect.poll(() => page.evaluate(fits)).toBe(true);
  await button(page, 'Sign out of Cloudflare Access').click();
  await expect(page).toHaveURL(origin + '/cdn-cgi/access/logout');
  await shared.db`insert into accounts(email,display_name,role,disabled_at) values (${other},'Test reviewer','member',now())`;
  await page.goto(origin + '/people');
  await expect(heading(page, 'Workspace access denied')).toBeVisible();
  expect(await shared.db`select 1 from sessions`).toHaveLength(0);
  await shared.db`update accounts set disabled_at=null where email=${other}`;
  await page.keyboard.press('Tab');
  await expect(button(page, 'Retry')).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(heading(page, 'Administrator access required')).toBeVisible();
  await expect(button(page, 'Add person')).toHaveCount(0);
  await expect(button(page, 'Account menu for Test reviewer')).toBeVisible();
});

test('Access recovery shows the disabled listener and sign-out closes all desk tabs', async ({
  page,
  shared,
  context,
}) => {
  await page.route('**/api/v1/session/access', (route) => route.abort(), { times: 1 });
  await page.goto(origin + '/investigations');
  await expect(heading(page, 'Unable to verify access')).toBeVisible();
  await button(page, 'Retry').click();
  await page.getByText('Connect this computer', { exact: true }).click();
  const disabled = page.getByText(/The private connection is unavailable on this desk/);
  await expect(disabled).toBeVisible();
  await expect(page.getByText(/pnpm investigator/)).toHaveCount(0);
  // An inert row only. No client is paired and no draft can start.
  await shared.db`with sample as (
    insert into api_tokens(owner_account_id,name,token_hash,prefix,scopes,expires_at)
    select id,'Test grant',gen_random_uuid()::text,'sample',array['investigate'],now()+interval '1 day'
    from accounts where email=${operator} returning id,owner_account_id
  ) insert into investigator_preferences(account_id,paired_id)
    select owner_account_id,id from sample`;
  await page.reload();
  await page.getByText('Reconnect or move to another computer', { exact: true }).click();
  await expect(disabled).toBeVisible();
  await expect(page.getByText(/pnpm investigator/)).toHaveCount(0);
  await expect.poll(() => page.evaluate(fits)).toBe(true);
  await shared.db`update sessions set expires_at=now()-interval '1 second'`;
  await button(page, 'Check connection').click();
  await expect(heading(page, 'Your session has ended')).toBeVisible();
  await button(page, 'Retry').click();
  await expect(heading(page, 'Investigations')).toBeVisible();
  const sibling = await context.newPage();
  await sibling.goto(origin + '/people');
  await expect(heading(sibling, 'Test operator (you)')).toBeVisible();
  const count = shared.openings();
  await button(page, 'Account menu for Test operator').click();
  const signOut = button(page, 'Sign out');
  await expect(signOut).toHaveAccessibleDescription(/other Cloudflare Access sessions/);
  await signOut.press('Enter');
  await expect(page).toHaveURL(origin + '/cdn-cgi/access/logout');
  await expect(heading(sibling, 'Signed out')).toBeVisible();
  await expect(button(sibling, 'Add person')).toHaveCount(0);
  expect(shared.openings()).toBe(count);
  expect(await shared.db`select 1 from sessions where expires_at>now()`).toHaveLength(0);
  expect(await shared.db`select 1 from audit_log where capability='auth.signout'`).toHaveLength(1);
});

test('concurrent opens share an audit entry and an older queued open cannot undo sign-out', async ({
  page,
  shared,
  context,
}) => {
  const second = await context.newPage();
  await Promise.all([page.goto(origin + '/people'), second.goto(origin + '/people')]);
  await expect(heading(page, 'Test operator (you)')).toBeVisible();
  await expect(heading(second, 'Test operator (you)')).toBeVisible();
  expect(await shared.db`select 1 from sessions`).toHaveLength(1);
  expect(await shared.db`select 1 from audit_log where capability='auth.signin'`).toHaveLength(1);

  const release = Promise.withResolvers<void>();
  const held = Promise.withResolvers<void>();
  shared.holdOpening(() => {
    held.resolve();
    return release.promise;
  });
  const waiting = await context.newPage();
  const queued = () =>
    page.evaluate(
      async () =>
        (await navigator.locks.query()).pending?.filter((lock) => lock.name === 'desk-account')
          .length
    );
  try {
    await second.reload();
    await held.promise;
    await button(page, 'Account menu for Test operator').click();
    await button(page, 'Sign out').click();
    await expect.poll(queued).toBe(1);
    await waiting.goto(origin + '/people');
    await expect.poll(queued).toBe(2);
  } finally {
    release.resolve();
  }
  await expect(page).toHaveURL(origin + '/cdn-cgi/access/logout');
  await expect(heading(waiting, 'Signed out')).toBeVisible();
  await expect(heading(second, 'Signed out')).toBeVisible();
  expect(shared.openings()).toBe(3);
  expect(await shared.db`select 1 from sessions`).toHaveLength(0);
  expect(await shared.db`select 1 from audit_log where capability='auth.signin'`).toHaveLength(1);
});

for (const fallback of [false, true]) {
  test(`a sibling rechecks by GET without another exchange (${fallback ? 'storage' : 'native'})`, async ({
    page,
    shared,
    context,
  }) => {
    if (fallback) await context.addInitScript(useBrowserStorage);
    await shared.db`insert into accounts(email,display_name,role) values (${other},'Test reviewer','member')`;
    await page.goto(origin + '/people');
    await expect(heading(page, 'Test operator (you)')).toBeVisible();
    const sibling = await context.newPage();
    shared.identify(other);
    await Promise.all([
      page.waitForResponse(
        (r) =>
          r.url() === origin + '/api/v1/session' &&
          r.request().method() === 'GET' &&
          r.status() === 200
      ),
      sibling.goto(origin + '/people'),
    ]);
    await expect(heading(page, 'Your account changed')).toBeVisible();
    await expect(button(page, 'Account menu for Test operator')).toHaveCount(0);
    await expect(heading(sibling, 'Administrator access required')).toBeVisible();
    expect(shared.openings()).toBe(2);
    expect(await shared.db`select 1 from sessions`).toHaveLength(1);
  });
}

test('a delayed session refusal leaves the new session in another tab intact', async ({
  page,
  shared,
  context,
}) => {
  await page.goto(origin + '/people');
  await expect(heading(page, 'Test operator (you)')).toBeVisible();
  const waiting = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  const second = await context.newPage();
  await shared.db`delete from sessions`;
  shared.holdRefusal(() => {
    waiting.resolve();
    return release.promise;
  });
  const earlier = page.evaluate(async () => (await fetch('/api/v1/session')).status);
  try {
    await waiting.promise;
    await second.goto(origin + '/people');
    await expect(heading(second, 'Test operator (you)')).toBeVisible();
  } finally {
    release.resolve();
  }
  expect(await earlier).toBe(401);
  expect(await second.evaluate(async () => (await fetch('/api/v1/session')).status)).toBe(200);
  expect(await shared.db`select id from sessions`).toHaveLength(1);
  expect(await shared.db`select 1 from audit_log where capability='auth.signin'`).toHaveLength(2);
});

test('an interrupted background check hides a case note until the account and role are confirmed', async ({
  page,
  shared,
}) => {
  const id = randomUUID();
  await shared.db`insert into cases(id,title,written_by_kind,severity) values (${id},'Access review','system','medium')`;
  await page.goto(origin + '/cases/' + id);
  const field = page.getByRole('textbox', { name: 'New note', exact: true });
  const text = 'Review this change before sharing it.';
  await field.fill(text);
  const interrupt = async (status?: 429 | 503) => {
    await page.route(
      '**/api/v1/session',
      (route) =>
        status
          ? route.fulfill({
              status,
              json: {
                error: {
                  code: status === 429 ? 'rate_limited' : 'internal',
                  message: 'Retry later.',
                },
              },
            })
          : route.abort(),
      { times: 1 }
    );
    await page.evaluate(() =>
      window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }))
    );
    await expect(heading(page, 'Checking your access')).toBeVisible();
    await expect(page.locator('.desk-shell')).toHaveAttribute('inert', '');
    await expect(page.locator('.desk-shell')).toHaveCSS('visibility', 'hidden');
    await expect(field).toBeHidden();
    await page.keyboard.press('Escape');
    await expect(heading(page, 'Checking your access')).toBeVisible();
    await expect.poll(() => page.evaluate(fits)).toBe(true);
  };
  for (const status of [undefined, 503, 429] as const) {
    await interrupt(status);
    if (status === 429) await expect(page.getByText(/Wait a minute/)).toBeVisible();
    await button(page, 'Retry').click();
    await expect(field).toHaveValue(text);
    await expect(field).toBeEditable();
    expect(shared.openings()).toBe(1);
  }
  await interrupt();
  await shared.db`update accounts set role='member' where email=${operator}`;
  await button(page, 'Retry').click();
  await expect(heading(page, 'Your account changed')).toBeVisible();
  await expect(page.locator('.desk-shell')).toHaveCount(0);
  expect(await shared.db`select 1 from case_notes`).toHaveLength(0);
  expect(shared.openings()).toBe(1);

  await button(page, 'Retry').click();
  await expect(field).toHaveValue('');
  await field.fill(text);
  await interrupt();
  await shared.db`update accounts set disabled_at=now() where email=${operator}`;
  await button(page, 'Retry').click();
  await expect(heading(page, 'Your session has ended')).toBeVisible();
  await expect(page.locator('.desk-shell')).toHaveCount(0);
  expect(await shared.db`select 1 from case_notes`).toHaveLength(0);
});

for (const unavailable of ['localStorage', 'indexedDB', 'read-only storage'] as const) {
  test(`a browser without Web Locks recovers on Retry after a storage failure (${unavailable})`, async ({
    page,
    shared,
  }) => {
    await page.addInitScript(useBrowserStorage);
    await observeClaim(page);
    await page.addInitScript((missing) => {
      // The app clears this test-only fragment before Retry reloads the page.
      if (location.hash !== '#storage-disabled') return;
      if (missing === 'read-only storage') {
        Storage.prototype.setItem = () => {
          throw new DOMException('Storage is read-only', 'QuotaExceededError');
        };
      } else {
        Object.defineProperty(window, missing, { value: undefined });
      }
    }, unavailable);
    await page.goto(origin + '/people#storage-disabled');
    await expect(heading(page, 'Unable to verify access')).toBeVisible();
    await expect(page).toHaveURL(origin + '/people');
    await button(page, 'Sign out of Cloudflare Access').click();
    await expect(page.getByText(/Sign-out could not start/)).toBeVisible();
    await expect(button(page, 'Sign out of Cloudflare Access')).toBeEnabled();
    expect(shared.openings()).toBe(0);
    expect(await shared.db`select 1 from sessions`).toHaveLength(0);
    await button(page, 'Retry').focus();
    await page.keyboard.press('Enter');
    await expect(heading(page, 'Test operator (you)')).toBeVisible();
    expect(shared.openings()).toBe(1);
    await expect(page.locator('html')).toHaveAttribute('data-checked-lease', 'true');
  });
}

function useBrowserStorage() {
  Object.defineProperty(navigator, 'locks', { value: undefined });
  Object.defineProperty(window, 'BroadcastChannel', { value: undefined });
}

// Observe a completed browser transaction so the test can hold a real request
// until a second tab has tried to open. No sleep or simulated database.
async function observeClaim(page: Page) {
  await page.addInitScript(() => {
    if (!window.indexedDB) return;
    let suspend = location.hash === '#suspended';
    const open = indexedDB.open.bind(indexedDB);
    indexedDB.open = (...args) => {
      const request = open(...args);
      request.addEventListener('success', () => {
        const db = request.result;
        if (db.name !== 'desk-account') return;
        const start = db.transaction.bind(db);
        db.transaction = (...params) => {
          const transaction = start(...params);
          if (suspend) {
            suspend = false;
            // Advance the wall clock after the wait check, before the first claim is read.
            transaction.objectStore('changes').count().onsuccess = () => {
              const now = Date.now;
              Date.now = () => now() + 40_000;
            };
          }
          transaction.addEventListener('complete', () => {
            document.documentElement.dataset.checkedLease = 'true';
          });
          return transaction;
        };
      });
      return request;
    };
  });
}

async function expectWaiting(page: Page) {
  await expect(page.locator('html')).toHaveAttribute('data-checked-lease', 'true');
  await expect(page.getByRole('status')).toHaveText('Opening your workspace...');
}

test('a second tab waits for the first sign-in to commit without Web Locks', async ({
  page,
  shared,
  context,
}) => {
  await context.addInitScript(useBrowserStorage);
  const sibling = await context.newPage();
  await observeClaim(sibling);
  const entered = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  shared.holdOpening(() => {
    entered.resolve();
    return release.promise;
  });
  try {
    await page.goto(origin + '/people');
    await entered.promise;
    await sibling.goto(origin + '/people');
    await expectWaiting(sibling);
    expect(shared.openings()).toBe(1);
  } finally {
    release.resolve();
  }
  await expect(heading(page, 'Test operator (you)')).toBeVisible();
  await expect(heading(sibling, 'Test operator (you)')).toBeVisible();
  expect(await shared.db`select 1 from sessions`).toHaveLength(1);
  expect(await shared.db`select 1 from audit_log where capability='auth.signin'`).toHaveLength(1);
});

test('a suspended tab checks its wait deadline before starting an exchange', async ({
  page,
  shared,
}) => {
  await page.addInitScript(useBrowserStorage);
  await observeClaim(page);
  await page.goto(origin + '/people#suspended');
  await expect(heading(page, 'Unable to verify access')).toBeVisible();
  expect(shared.openings()).toBe(0);
  expect(await shared.db`select 1 from sessions`).toHaveLength(0);
  await button(page, 'Retry').click();
  await expect(heading(page, 'Test operator (you)')).toBeVisible();
  expect(shared.openings()).toBe(1);
});

test('a queued storage fallback cannot reopen after sign-out', async ({
  page,
  shared,
  context,
}) => {
  await context.addInitScript(useBrowserStorage);
  await page.goto(origin + '/people');
  await expect(heading(page, 'Test operator (you)')).toBeVisible();
  const sibling = await context.newPage();
  await observeClaim(sibling);
  const entered = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  await page.route('**/api/v1/session', async (route) => {
    if (route.request().method() === 'DELETE') {
      entered.resolve();
      await release.promise;
    }
    await route.fallback();
  });
  try {
    await button(page, 'Account menu for Test operator').click();
    await button(page, 'Sign out').click();
    await entered.promise;
    await sibling.goto(origin + '/people');
    await expectWaiting(sibling);
  } finally {
    release.resolve();
  }
  await expect(page).toHaveURL(origin + '/cdn-cgi/access/logout');
  await expect(heading(sibling, 'Signed out')).toBeVisible();
  expect(shared.openings()).toBe(1);
  expect(await shared.db`select 1 from sessions`).toHaveLength(0);
});

test('storage fallback releases a failed request and recovers an abandoned deadline', async ({
  page,
  shared,
  context,
}) => {
  await context.addInitScript(useBrowserStorage);
  await page.route('**/api/v1/session/access', (route) => route.abort(), { times: 1 });
  await page.goto(origin + '/people');
  await expect(heading(page, 'Unable to verify access')).toBeVisible();

  const entered = Promise.withResolvers<void>();
  const closed = Promise.withResolvers<void>();
  await page.route('**/api/v1/session/access', async (route) => {
    entered.resolve();
    await closed.promise;
    await route.abort();
  });
  const sibling = await context.newPage();
  await observeClaim(sibling);
  try {
    await button(page, 'Retry').click();
    await entered.promise;
    await sibling.goto(origin + '/people');
    await expectWaiting(sibling);
    const until = await sibling.evaluate(async () => {
      const db = await new Promise<IDBDatabase>((resolve, reject) => {
        const open = indexedDB.open('desk-account', 1);
        open.onsuccess = () => resolve(open.result);
        open.onerror = () => reject(new Error('Missing browser database'));
      });
      try {
        return await new Promise<unknown[]>((resolve, reject) => {
          const request = db.transaction('changes').objectStore('changes').getAll();
          request.onsuccess = () => resolve(request.result);
          request.onerror = () => reject(new Error('Missing lease'));
        });
      } finally {
        db.close();
      }
    });
    expect(until).toEqual([expect.any(Number)]);
    await page.close();
  } finally {
    closed.resolve();
  }
  await sibling.clock.setFixedTime(new Date(Date.now() + 40_000));
  await button(sibling, 'Retry').click();
  await expect(heading(sibling, 'Test operator (you)')).toBeVisible();
  expect(shared.openings()).toBe(1);
  expect(await shared.db`select 1 from sessions`).toHaveLength(1);
});

test('tabs coordinate sign-in and sign-out when only browser storage is available', async ({
  page,
  shared,
  context,
}) => {
  await context.addInitScript(useBrowserStorage);
  const sibling = await context.newPage();
  await Promise.all([page.goto(origin + '/people'), sibling.goto(origin + '/people')]);
  await expect(heading(page, 'Test operator (you)')).toBeVisible();
  await expect(heading(sibling, 'Test operator (you)')).toBeVisible();
  expect(await shared.db`select 1 from sessions`).toHaveLength(1);
  expect(await shared.db`select 1 from audit_log where capability='auth.signin'`).toHaveLength(1);
  await button(page, 'Account menu for Test operator').click();
  await button(page, 'Sign out').click();
  await expect(page).toHaveURL(origin + '/cdn-cgi/access/logout');
  await expect(heading(sibling, 'Signed out')).toBeVisible();
  expect(shared.openings()).toBe(2);
  expect(await shared.db`select 1 from sessions`).toHaveLength(0);
});

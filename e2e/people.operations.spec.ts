import type { Page } from '@playwright/test';
import { z } from 'zod';
import { expect, test } from './desk.js';
import { openDirectory, openPage } from './screens.js';

const route = '/api/v1/capabilities/';
const sample = { display_name: 'Night shift', email: 'night@example.test', role: 'member' };
const width = () => document.documentElement.scrollWidth <= window.innerWidth + 1;
const buttons = (page: Page) => (name: string) => page.getByRole('button', { name, exact: true });
function team(page: Page, origin: string) {
  const button = buttons(page);
  const main = page.getByRole('main');
  const dialog = page.getByRole('dialog');
  const search = page.getByLabel('Name or email');
  const row = (email: string) => main.getByRole('listitem').filter({ hasText: email });
  const member = row(sample.email);
  const post = (capability: string, data: object) =>
    page.request.post(origin + route + capability, { data, headers: { origin } });
  const create = async () => {
    const response = await post('accounts.create', sample);
    expect(response.status()).toBe(200);
    return z.object({ result: z.object({ id: z.guid() }) }).parse(await response.json()).result.id;
  };
  const act = async (action: string, confirm = true) => {
    await member
      .getByRole('button', { name: `${action} for ${sample.display_name}`, exact: true })
      .click();
    await expect(dialog.getByRole('heading', { name: action, exact: true })).toBeVisible();
    await expect(dialog).toContainText(sample.email);
    const warning =
      action === 'Create sign-in link'
        ? 'invalidates earlier unused links'
        : action === 'Restore access'
          ? 'restores the previous role'
          : 'revokes all sessions';
    await expect(dialog).toContainText(warning);
    expect(await dialog.evaluate((element) => element.scrollWidth <= element.clientWidth + 1)).toBe(
      true
    );
    await dialog.getByRole('button', { name: confirm ? action : 'Cancel', exact: true }).click();
  };
  // The recipient signs in once in a separate disposable context. Never put the
  // sign-in material in a URL, assertion, trace, clipboard, file or log.
  const signIn = async (recipient: Page, id: string) => {
    const issued = await post('accounts.create_signin_link', { account_id: id });
    try {
      expect(issued.status()).toBe(200);
      const schema = z.object({ result: z.object({ signin_token: z.string() }) });
      const response = await recipient.request.post(origin + '/api/v1/session', {
        headers: { origin },
        data: schema.parse(await issued.json()).result,
      });
      expect(response.ok()).toBe(true);
      await response.dispose();
    } finally {
      await issued.dispose();
    }
  };
  return {
    main,
    button,
    dialog,
    search,
    row,
    member,
    post,
    create,
    act,
    signIn,
    open: () => page.goto(origin + '/people'),
  };
}

test('administrators find accounts by name or email, page and recover from an interrupted read', async ({
  page,
  desk,
}) => {
  const { main, button, row, search, post } = team(page, desk.origin);
  await page.goto(desk.origin + '/');
  const pause = Promise.withResolvers<void>();
  await page.route(
    '**' + route + 'people.list',
    async (request) => {
      await pause.promise;
      await request.abort();
    },
    { times: 1 }
  );
  await openPage(page, 'Team access');
  try {
    await expect(main.getByText('Loading accounts...')).toBeVisible();
  } finally {
    pause.resolve();
  }
  await expect(main.getByRole('alert')).toContainText('The request failed');
  await button('Retry').click();
  await expect(main.getByRole('heading', { name: 'Team access' })).toBeVisible();
  const self = main.getByRole('listitem').filter({ hasText: '(you)' });
  await expect(self).toContainText('A second administrator manages your access.');
  await expect(self.getByRole('button')).toHaveCount(0);
  expect(
    (
      await post('people.update', {
        id: desk.accountId,
        operation: 'member',
        was_role: 'admin',
        was_active: true,
      })
    ).status()
  ).toBe(403);
  await desk.owner`insert into accounts(display_name,email,role)
  select 'Shift '||n,'desk-'||n||'@example.test','member' from generate_series(1,28)n`;
  await button('Refresh').click();
  const results = main.getByRole('listitem');
  await expect(results).toHaveCount(25);
  await expect(button('Previous page')).toBeDisabled();
  const first = await results.first().getByRole('heading').innerText();
  await button('Next page').click();
  await expect(results).toHaveCount(4);
  await expect(button('Next page')).toBeDisabled();
  await button('Previous page').click();
  await expect(results.first().getByRole('heading')).toHaveText(first);
  await button('Next page').click();
  await expect(results).toHaveCount(4);
  await search.fill(' SHIFT ');
  await search.press('Enter');
  await expect(results).toHaveCount(25);
  await expect(search).toHaveValue('SHIFT');
  await expect(button('Previous page')).toBeDisabled();
  await search.fill('DESK-27@');
  await button('Search').click();
  await expect(row('desk-27@example.test')).toBeVisible();
  await expect(results).toHaveCount(1);
  await search.fill('no matches');
  await button('Search').click();
  await expect(main.getByText(/No matching accounts/)).toBeVisible();
  await button('Clear').click();
  await expect(search).toHaveValue('');
  await expect(button('Clear')).toHaveCount(0);
  await expect(results).toHaveCount(25);
  expect(await page.evaluate(width)).toBe(true);
});

test('adding a person validates fields, defaults to member and recovers from duplicate emails', async ({
  page,
  desk,
}) => {
  const { button, dialog, open, member, row, search } = team(page, desk.origin);
  await open();
  const add = button('Add person');
  const submit = button('Create account');
  const name = dialog.getByLabel('Full name');
  const email = dialog.getByLabel('Email address');
  const role = dialog.getByLabel('Role', { exact: true });
  await add.click();
  await expect(name).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(email).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(role).toBeFocused();
  await name.fill('Discarded');
  await button('Cancel').click();
  await expect(add).toBeFocused();
  await add.press('Enter');
  await expect(name).toHaveValue('');
  await page.keyboard.press('Escape');
  await expect(add).toBeFocused();
  await add.click();
  await expect(role).toHaveValue('member');
  await submit.click();
  await expect(name).toBeFocused();
  await name.fill('   ');
  await email.fill('incomplete');
  await submit.click();
  await expect(email).toBeFocused();
  await email.fill('invalid@local');
  await submit.click();
  await expect(dialog.getByRole('alert')).toContainText('Enter a name and a complete email');
  await name.fill('  ' + sample.display_name + '  ');
  await submit.click();
  await expect(dialog.getByRole('alert')).toContainText('Enter a name and a complete email');
  await email.fill('  ' + sample.email.toUpperCase() + '   ');
  const gate = Promise.withResolvers<void>();
  await page.route(
    '**' + route + 'accounts.create',
    async (request) => {
      await gate.promise;
      await request.continue();
    },
    { times: 1 }
  );
  await email.press('Enter');
  try {
    await expect(button('Adding...')).toBeDisabled();
    await expect(button('Cancel')).toBeDisabled();
    await page.keyboard.press('Escape');
    await expect(dialog).toBeVisible();
  } finally {
    gate.resolve();
  }
  await expect(member).toContainText('Member');
  await expect(search).toHaveValue(sample.email);
  await expect(page.getByText(/Added Night shift/)).toBeVisible();
  await add.click();
  await name.fill('Coordinator');
  await role.selectOption('admin');
  await email.fill(sample.email.toUpperCase());
  await submit.click();
  await expect(dialog.getByRole('alert')).toContainText('already registered');
  await expect(name).toHaveValue('Coordinator');
  await expect(role).toHaveValue('admin');
  const admin = 'coordinator@example.test';
  await email.fill(admin);
  await submit.click();
  await expect(row(admin)).toContainText('Administrator');
  await page.reload();
  await expect(member).toContainText('Member');
  await expect(row(admin)).toContainText('Administrator');
  expect(await desk.owner`select count(*)::int as n from accounts`).toEqual([{ n: 3 }]);
  expect(await page.evaluate(width)).toBe(true);
});

test('sign-in link controls warn about replacement, handle clipboard denial and expire', async ({
  page,
  desk,
}) => {
  const { open, button, create, dialog, act } = team(page, desk.origin);
  const id = await create();
  // Exercise both outcomes without reading or writing the system clipboard.
  await page.addInitScript(() => {
    let blocked = true;
    Object.defineProperty(navigator, 'clipboard', {
      value: {
        writeText: () => {
          if (!blocked) return Promise.resolve();
          blocked = false;
          return Promise.reject(new Error('Unavailable'));
        },
      },
    });
  });
  const active = async () =>
    desk.owner`select count(*)::int as n from signin_links where account_id=${id} and used_at is null`;
  await open();
  const action = 'Create sign-in link';
  await act(action, false);
  expect(await active()).toEqual([{ n: 0 }]);
  await act(action);
  await expect(dialog.getByText('Sign-in link ready')).toBeVisible();
  await expect(dialog).toContainText('It can be used once');
  expect(await active()).toEqual([{ n: 1 }]);
  await button('Copy link').click();
  await expect(dialog.getByRole('alert')).toContainText('Clipboard unavailable');
  await button('Copy link').click();
  await expect(dialog.getByRole('status')).toContainText('Link copied.');
  await expect(dialog.getByRole('alert')).toHaveCount(0);
  await button('Close').click();
  await expect(dialog).not.toBeVisible();
  await act(action);
  await expect(dialog.getByText('Sign-in link ready')).toBeVisible();
  await expect(dialog.getByRole('status')).toHaveCount(0);
  expect(await active()).toEqual([{ n: 1 }]);
  expect(
    await desk.owner`select count(*)::int as n from signin_links where account_id=${id} and used_at is not null`
  ).toEqual([{ n: 1 }]);
  await page.clock.setFixedTime(Date.now() + 16 * 60_000);
  await button('Copy link').click();
  await expect(dialog.getByRole('alert')).toContainText('This link expired');
  await page.keyboard.press('Escape');
  await expect(dialog).not.toBeVisible();
  await page.clock.setFixedTime(Date.now());
  await act(action);
  await button('Copy link').click();
  await expect(dialog.getByRole('status')).toContainText('Link copied.');
  await button('Close').click();
  expect(await page.evaluate(width)).toBe(true);
});

test('a member needs a new sign-in after promotion or demotion and cannot manage team access', async ({
  page,
  desk,
  browser,
}) => {
  const { open, button, create, act, member, signIn } = team(page, desk.origin);
  const id = await create();
  await open();
  const context = await browser.newContext({ viewport: page.viewportSize() });
  try {
    const recipient = await context.newPage();
    const profile = team(recipient, desk.origin);
    const denied = recipient.getByRole('heading', { name: 'Administrator access required' });
    const signedOut = recipient.getByRole('heading', { name: 'Sign in', exact: true });
    await profile.open();
    await expect(signedOut).toBeVisible();
    await signIn(recipient, id);
    await profile.open();
    await expect(denied).toBeVisible();
    await expect(profile.button('Add person')).toHaveCount(0);
    await openDirectory(recipient);
    await expect(recipient.getByRole('option', { name: 'Team access', exact: true })).toHaveCount(
      0
    );
    await profile.button('Close search').click();
    expect((await profile.post('people.list', {})).status()).toBe(403);
    expect(
      (
        await profile.post('people.update', {
          id: desk.accountId,
          operation: 'suspend',
          was_role: 'admin',
          was_active: true,
        })
      ).status()
    ).toBe(403);
    expect(
      (await profile.post('accounts.create', { ...sample, email: 'other@example.test' })).status()
    ).toBe(403);
    await recipient.getByRole('link', { name: 'Return to the rundown' }).click();
    await expect(recipient).toHaveURL(desk.origin + '/');
    await button('Refresh').click();
    await expect(member).toContainText('Sessions 1');
    await act('Make administrator', false);
    await expect(member).toContainText('Member');
    await act('Make administrator');
    await expect(member).toContainText(/Administrator.*Sessions 0/);
    await recipient.reload();
    await expect(signedOut).toBeVisible();
    await signIn(recipient, id);
    await profile.open();
    await expect(profile.button('Add person')).toBeEnabled();
    await expect(profile.member).toContainText('(you)');
    await expect(profile.member.getByRole('button')).toHaveCount(0);
    expect(await recipient.evaluate(width)).toBe(true);
    await act('Make member', false);
    await expect(member).toContainText('Administrator');
    await act('Make member');
    await expect(member).toContainText('Member');
    await profile.button('Refresh').click();
    await expect(signedOut).toBeVisible();
    await expect(recipient.getByRole('alert')).toContainText('Your session has ended');
    await signIn(recipient, id);
    await profile.open();
    await expect(denied).toBeVisible();
  } finally {
    await context.close();
  }
});

test('revoking access disconnects local grants, suspension persists and restoration requires new sign-in', async ({
  page,
  desk,
  browser,
}) => {
  const { open, member, button, create, act, signIn } = team(page, desk.origin);
  const id = await create();
  // An inert metadata row is sufficient to check presentation and revocation.
  await desk.owner`with grant_row as (
    insert into api_tokens(owner_account_id,name,token_hash,prefix,scopes,expires_at)
    values(${id},'Local grant',gen_random_uuid()::text,'sample',array['investigate'],now()+interval '1 day') returning id
  ) insert into investigator_preferences(account_id,paired_id,enabled,runner_state,checked_at)
    select ${id},id,true,'online',now() from grant_row`;
  const context = await browser.newContext({ viewport: page.viewportSize() });
  try {
    const recipient = await context.newPage();
    const profile = team(recipient, desk.origin);
    const denied = recipient.getByRole('heading', { name: 'Administrator access required' });
    const signedOut = recipient.getByRole('heading', { name: 'Sign in', exact: true });
    await signIn(recipient, id);
    await profile.open();
    await expect(denied).toBeVisible();
    await open();
    await expect(member).toContainText(/Sessions 1.*Tokens 1/);
    await act('Create sign-in link');
    await button('Close').click();
    await act('Revoke sessions and tokens', false);
    await expect(member).toContainText(/Sessions 1.*Tokens 1/);
    await act('Revoke sessions and tokens');
    await expect(page.getByText(/Sessions, links and tokens were revoked/)).toBeVisible();
    await expect(member).toContainText(/Member.*Active.*Sessions 0.*Tokens 0/);
    expect(
      await desk.owner`select id from signin_links where account_id=${id} and used_at is null`
    ).toHaveLength(0);
    expect(
      await desk.owner`select revoked_at is not null as revoked from api_tokens where owner_account_id=${id}`
    ).toEqual([{ revoked: true }]);
    expect(
      await desk.owner`select enabled,paired_id,checked_at,runner_state from investigator_preferences where account_id=${id}`
    ).toEqual([{ enabled: false, paired_id: null, checked_at: null, runner_state: null }]);
    await recipient.reload();
    await expect(signedOut).toBeVisible();
    await signIn(recipient, id);
    await profile.open();
    await expect(denied).toBeVisible();
    await act('Suspend access', false);
    await expect(member).toContainText('Active');
    await act('Suspend access');
    await expect(member).toContainText('Suspended');
    await page.reload();
    await expect(member.getByRole('button')).toHaveCount(1);
    await expect(member.getByRole('button', { name: 'Restore access' })).toBeVisible();
    await recipient.reload();
    await expect(signedOut).toBeVisible();
    await act('Restore access', false);
    await expect(member).toContainText('Suspended');
    await act('Restore access');
    await expect(member).toContainText(/Member.*Active.*Sessions 0/);
    await expect(page.getByText(/Access restored.*Issue a new sign-in link/)).toBeVisible();
    await profile.open();
    await expect(signedOut).toBeVisible();
    await signIn(recipient, id);
    await profile.open();
    await expect(denied).toBeVisible();
    expect(await page.evaluate(width)).toBe(true);
  } finally {
    await context.close();
  }
});

test('stale role and access prompts are rejected, interrupted saves can retry and admin loss is enforced', async ({
  page,
  desk,
}) => {
  const { open, member, button, post, create, dialog } = team(page, desk.origin);
  const id = await create();
  const prompt = (name: string) =>
    member.getByRole('button', { name: `${name} for ${sample.display_name}`, exact: true }).click();
  const confirmBtn = (name: string) => dialog.getByRole('button', { name, exact: true });
  const changed = dialog.getByRole('alert');
  await open();
  await prompt('Suspend access');
  const promote = await post('people.update', {
    id,
    was_role: 'member',
    was_active: true,
    operation: 'admin',
  });
  expect(promote.status()).toBe(200);
  await confirmBtn('Suspend access').click();
  await expect(changed).toContainText('This account changed');
  await button('Cancel').click();
  await expect(member).toContainText(/Administrator.*Active/);
  await prompt('Make member');
  const suspend = await post('people.update', {
    id,
    was_role: 'admin',
    was_active: true,
    operation: 'suspend',
  });
  expect(suspend.status()).toBe(200);
  await confirmBtn('Make member').click();
  await expect(changed).toContainText('This account changed');
  await button('Cancel').click();
  await expect(member).toContainText(/Administrator.*Suspended/);
  await prompt('Restore access');
  await page.route('**' + route + 'people.update', (request) => request.abort(), { times: 1 });
  await confirmBtn('Restore access').click();
  await expect(changed).toContainText('The request failed');
  const pending = Promise.withResolvers<void>();
  await page.route(
    '**' + route + 'people.update',
    async (request) => {
      await pending.promise;
      await request.continue();
    },
    { times: 1 }
  );
  await confirmBtn('Restore access').click();
  try {
    await expect(button('Updating...')).toBeDisabled();
    await expect(button('Cancel')).toBeDisabled();
    await page.keyboard.press('Escape');
    await expect(dialog).toBeVisible();
  } finally {
    pending.resolve();
  }
  await expect(member).toContainText(/Administrator.*Active/);
  await prompt('Make member');
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await confirmBtn('Make member').click();
  await expect(changed).toContainText('not allowed');
  await button('Cancel').click();
  await page.reload();
  await expect(page.getByRole('heading', { name: 'Administrator access required' })).toBeVisible();
  expect(await desk.owner`select role,disabled_at from accounts where id=${id}`).toEqual([
    { role: 'admin', disabled_at: null },
  ]);
});

test('a long valid email can be created, found and selected for access management', async ({
  page,
  desk,
}) => {
  const { open, row, button, dialog, search, main } = team(page, desk.origin);
  await open();
  const email =
    'a'.repeat(64) +
    '@' +
    'b'.repeat(63) +
    '.' +
    'c'.repeat(63) +
    '.' +
    'd'.repeat(48) +
    '.example.test';
  expect(email).toHaveLength(254);
  await button('Add person').click();
  await dialog.getByLabel('Full name').fill('Night coordinator');
  await dialog.getByLabel('Email address').fill(email);
  await button('Create account').click();
  await expect(main.getByText(/Added Night coordinator/)).toBeVisible();
  await expect(row(email)).toBeVisible();
  await expect(main.getByRole('alert')).toHaveCount(0);
  await button('Clear').click();
  await search.fill(email);
  await expect(search).toHaveValue(email);
  await button('Search').click();
  await expect(row(email).getByRole('button', { name: 'Create sign-in link' })).toBeVisible();
  expect(await page.evaluate(width)).toBe(true);
});

test('long account names wrap in notices, rows and confirmation dialogs', async ({
  page,
  desk,
}) => {
  const { open, member, button, dialog, main } = team(page, desk.origin);
  await open();
  const name = 'Operator' + 'W'.repeat(192);
  await button('Add person').click();
  await dialog.getByLabel('Full name').fill(name);
  await dialog.getByLabel('Email address').fill(sample.email);
  await button('Create account').click();
  await expect(member).toContainText(name);
  await expect(main.getByText(/Added Operator/)).toBeVisible();
  expect(await page.evaluate(width)).toBe(true);
  await member.getByRole('button', { name: 'Suspend access' }).click();
  expect(await dialog.evaluate((element) => element.scrollWidth <= element.clientWidth + 1)).toBe(
    true
  );
  await dialog.getByRole('button', { name: 'Suspend access', exact: true }).click();
  await expect(member).toContainText('Suspended');
  expect(await page.evaluate(width)).toBe(true);
  await member.getByRole('button', { name: 'Restore access' }).click();
  await dialog.getByRole('button', { name: 'Restore access', exact: true }).click();
  await expect(member).toContainText('Active');
  await expect(main.getByText(/Access restored for Operator/)).toBeVisible();
  expect(await page.evaluate(width)).toBe(true);
});

test('a suspension invalidates an open link prompt and a fresh prompt works after restoration', async ({
  page,
  desk,
}) => {
  const { create, member, dialog, button, act, post, open } = team(page, desk.origin);
  const id = await create();
  await open();
  await member.getByRole('button', { name: 'Create sign-in link' }).click();
  await expect(dialog).toContainText('one sign-in within 15 minutes');
  const response = await post('people.update', {
    id,
    operation: 'suspend',
    was_role: 'member',
    was_active: true,
  });
  expect(response.status()).toBe(200);
  await dialog.getByRole('button', { name: 'Create sign-in link', exact: true }).click();
  await expect(dialog.getByRole('alert')).toContainText('This account changed');
  await expect(button('Copy link')).toHaveCount(0);
  expect(await desk.owner`select id from signin_links where account_id=${id}`).toHaveLength(0);
  await button('Cancel').click();
  await expect(member).toContainText('Suspended');
  await act('Restore access');
  await expect(member).toContainText('Active');
  await act('Create sign-in link');
  await expect(dialog.getByRole('heading', { name: 'Sign-in link ready' })).toBeVisible();
  await button('Close').click();
  expect(
    await desk.owner`select id from signin_links where account_id=${id} and used_at is null`
  ).toHaveLength(1);
});

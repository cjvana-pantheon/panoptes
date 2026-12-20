import { z } from 'zod';
import { expect, test } from './desk.js';

test('distinguish same-name grants by owner when reviewing and revoking a connection', async ({
  desk,
  page,
}) => {
  const owner = 'Evening team ' + 'R'.repeat(100);
  // Only inert metadata. These rows cannot authenticate a computer.
  await desk.app`with person as (
    insert into accounts (email,display_name,role) values ('evening@example.test',${owner},'member')
    returning id
  ) insert into api_tokens(owner_account_id,name,token_hash,prefix,scopes,expires_at)
    select id,'Local Codex investigator',gen_random_uuid()::text,'evening1',array['investigate'],now()+interval '1 day' from person
    union all select ${desk.accountId}::uuid,'Local Codex investigator',gen_random_uuid()::text,'morning1',array['investigate'],now()+interval '1 day'`;
  const listing = '**/api/v1/capabilities/tokens.list';
  const gate = Promise.withResolvers<void>();
  await page.route(
    listing,
    async (route) => {
      await gate.promise;
      await route.continue();
    },
    { times: 1 }
  );
  const response = page.waitForResponse(listing);
  const table = page.getByRole('table', { name: 'API tokens' });
  try {
    await page.goto(desk.origin + '/tokens');
    await expect(table.getByRole('status')).toContainText('Loading');
    await expect(table.getByText(/Owned by/)).toHaveCount(0);
  } finally {
    gate.resolve();
  }
  const meta = z
    .object({
      result: z.object({
        items: z.array(z.looseObject({ owner_name: z.string(), owner_account_id: z.guid() })),
      }),
    })
    .parse(await (await response).json());
  expect(meta.result.items.map((row) => row.owner_name).sort()).toEqual([owner, 'Operator']);
  for (const row of meta.result.items) {
    for (const field of ['token', 'token_hash', 'email', 'owner_email']) {
      expect(Object.hasOwn(row, field)).toBe(false);
    }
  }
  const rowFor = (name: string) => table.getByRole('row').filter({ hasText: 'Owned by ' + name });
  const morning = rowFor('Operator');
  const evening = rowFor(owner);
  await expect(morning).toContainText('morning1');
  await expect(evening).toContainText('evening1');
  const revoke = evening.getByRole('button', { name: 'Revoke Local Codex investigator' });
  await expect(revoke).toHaveAccessibleDescription('Owned by ' + owner);
  await morning.getByRole('button').press('Enter');
  const dialog = page.getByRole('dialog', { name: 'Revoke this token?' });
  await expect(dialog).toContainText('belongs to Operator');
  await expect(dialog).toContainText('morning1');
  await page.keyboard.press('Escape');
  await revoke.press('Enter');
  await expect(dialog).toContainText('belongs to ' + owner);
  await expect(dialog).toContainText('evening1');
  await expect(dialog).toContainText('This cannot be undone.');
  await expect(dialog.getByRole('button', { name: 'Cancel' })).toBeFocused();
  expect(await dialog.evaluate((d) => d.scrollWidth <= d.clientWidth + 1)).toBe(true);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(
    true
  );
  const confirm = dialog.getByRole('button', { name: 'Revoke token' });
  await page.route('**/capabilities/tokens.revoke', (r) => r.abort(), { times: 1 });
  await confirm.click();
  await expect(dialog.getByRole('alert')).toBeVisible();
  await expect(dialog).toContainText(owner);
  await confirm.press('Enter');
  await expect(evening).toContainText('Revoked');
  await page.reload();
  await expect(morning).toContainText('Active');
  await expect(evening).toContainText('Revoked');
  await expect(evening.getByRole('button')).toHaveCount(0);
  expect(await desk.app`select prefix from api_tokens where revoked_at is not null`).toEqual([
    { prefix: 'evening1' },
  ]);

  // Equal creation times across a full page exercise the ID tie-break after joining owners.
  await desk.app`insert into api_tokens(owner_account_id,name,token_hash,prefix,scopes,expires_at)
    select ${desk.accountId},'Report '||n,gen_random_uuid()::text,'inactive',array['read'],now()+interval '1 day'
    from generate_series(1,25) n`;
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await expect(table.getByText('Owned by Operator')).toHaveCount(25);
  await page.getByRole('button', { name: 'Next page' }).click();
  await expect(morning).toContainText('morning1');
  await expect(evening).toContainText('evening1');
  await page.getByRole('button', { name: 'Previous page' }).click();
  await expect(table.getByText('Owned by Operator')).toHaveCount(25);
  await expect(evening).toHaveCount(0);

  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.reload();
  await expect(page.getByRole('heading', { name: 'Administrator access required' })).toBeVisible();
  await expect(table).toHaveCount(0);
  await expect(page.getByText(owner)).toHaveCount(0);
});

test('explain the team queue to a member before enabling personal usage', async ({
  page,
  desk,
}) => {
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.goto(desk.origin + '/investigations');
  const panel = page.getByRole('region', { name: 'My draft usage' });
  const control = (name: string) => panel.getByRole('button', { name, exact: true });
  const notice = panel.getByText(/your allowance for any eligible case in the team queue/);
  const enable = control('Enable drafts');
  await expect(panel.getByText('No computer paired')).toBeVisible();
  await expect(enable).toHaveCount(0);
  await expect(notice).toHaveCount(0);
  await desk.app`with fixture as (
    insert into api_tokens(owner_account_id,name,token_hash,prefix,scopes,expires_at)
    values(${desk.accountId},'Sample pairing',gen_random_uuid()::text,'inactive',array['investigate'],now()+interval '1 day') returning id
  ) insert into investigator_preferences(account_id,paired_id,enabled,runner_state,checked_at)
    select ${desk.accountId},id,false,'online',now() from fixture`;
  await control('Check connection').click();
  await expect(notice).toBeVisible();
  await expect(enable).toHaveAccessibleDescription(/including requests from teammates/);
  await panel.getByLabel('Keep available (%)').fill('96');
  await expect(enable).toBeDisabled();
  await control('Discard edits').press('Enter');
  await enable.press('Enter');
  await expect(control('Pause drafts')).toBeEnabled();
  await page.reload();
  await expect(control('Pause drafts')).toHaveAccessibleDescription(/your allowance/);
  await control('Pause drafts').press('Enter');
  await expect(enable).toBeEnabled();
  await expect(notice).toBeVisible();
  await expect(panel.getByText('Drafts paused', { exact: true })).toBeVisible();
  expect(await panel.evaluate((el) => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
});

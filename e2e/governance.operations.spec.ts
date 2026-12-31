import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import type { Page } from '@playwright/test';
import { z } from 'zod';
import { expect, test } from './desk.js';
import { openPage } from './screens.js';

function reviewDesk(page: Page, origin: string) {
  const post = (name: string, data: object) =>
    page.request.post(origin + '/api/v1/capabilities/' + name, { data, headers: { origin } });
  const invoke = async (name: string, data: object) => {
    const reply = await post(name, data);
    expect(reply.status()).toBe(200);
    return z.object({ result: z.unknown() }).parse(await reply.json()).result;
  };
  const button = (name: string | RegExp) =>
    page.getByRole('button', { name, exact: typeof name === 'string' });
  const modal = page.getByRole('dialog');
  const getId = async (external: string) => {
    const result = await invoke('identities.search', { q: external });
    return z.object({ items: z.tuple([z.object({ id: z.guid() })]) }).parse(result).items[0].id;
  };
  const checkWidth = async () =>
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)
    ).toBe(true);
  const download = async () => {
    const waiting = page.waitForEvent('download');
    await button('Export JSON').click();
    const file = await waiting;
    return { name: file.suggestedFilename(), content: await readFile(await file.path(), 'utf8') };
  };
  const decide = async (decision: string, reason: string) => {
    const label =
      decision === 'keep' || decision === 'remove_requested' ? 'Decision' : 'Data class';
    await modal.getByLabel(label, { exact: true }).selectOption(decision);
    await modal.getByLabel('Reason').fill(reason);
    await button(label === 'Decision' ? 'Record decision' : 'Save class').click();
  };
  return {
    button,
    modal,
    post,
    invoke,
    getId,
    checkWidth,
    download,
    decide,
    open: () => page.goto(origin + '/governance'),
  };
}

test('only signed-in administrators choose review subjects and record expiring access decisions', async ({
  page,
  desk,
}) => {
  const { button, modal, invoke, getId, post, checkWidth, decide } = reviewDesk(page, desk.origin);
  // While no identity is in scope, the warning below the toolbar repeats this button.
  const editScope = button('Edit scope').first();
  await invoke('identities.upsert', {
    identities: [
      {
        kind: 'user',
        external_id: 'review-user',
        role: 'maintainer',
        display_name: 'Excluded label',
      },
      { kind: 'user', external_id: 'unrelated', role: 'external-only' },
    ],
  });
  const user = await getId('review-user');
  await page.goto(desk.origin + '/identities');
  await button(/review-user/).click();
  await expect(page.getByText('Identity ID', { exact: true })).toBeVisible();
  await expect(page.getByText(user, { exact: true })).toBeVisible();
  await openPage(page, 'Governance');
  await expect(page).toHaveURL(desk.origin + '/governance');
  await expect(page.getByText(/Choose internal user/)).toBeVisible();
  await expect(button('Export JSON')).toBeDisabled();
  await editScope.click();
  const ids = modal.getByLabel('Identity record IDs');
  await ids.fill(user);
  await button('Cancel').click();
  await editScope.click();
  await expect(ids).toHaveValue('');
  await ids.fill(user + ',' + user);
  await expect(button('Save scope')).toBeDisabled();
  await expect(modal.getByText(/250 unique/)).toBeVisible();
  await ids.fill(' , ');
  await expect(button('Save scope')).toBeDisabled();
  await ids.fill('bad');
  await expect(button('Save scope')).toBeDisabled();
  await ids.fill(randomUUID());
  const interval = modal.getByLabel('Review interval in days');
  await interval.fill('0');
  await expect(button('Save scope')).toBeDisabled();
  await interval.fill('30');
  await button('Save scope').click();
  await expect(modal.getByRole('alert')).toContainText('every ID');
  await ids.fill(user);
  await button('Save scope').click();
  await expect(page.getByText('Review scope saved.')).toBeVisible();
  await expect(button(/^Review User/)).toHaveCount(1);
  await expect(page.locator('body')).not.toContainText('Excluded label');
  await expect(page.locator('body')).not.toContainText('external-only');
  await page.reload();
  await expect(page.getByText(/Every 30 days/)).toBeVisible();
  await page.getByLabel('Identity type').selectOption('api_key');
  await expect(page.getByText(/No matches/)).toBeVisible();
  await button('Clear').click();
  await page.getByLabel('ID, role, plan or permission').fill('maintainer');
  await button('Search').click();
  await button(/^Review User/).click();
  await expect(modal.getByText(user)).toBeVisible();
  await expect(button('Record decision')).toBeDisabled();
  await modal.getByLabel('Decision', { exact: true }).selectOption('keep');
  await modal.getByLabel('Reason').fill('   ');
  await expect(button('Record decision')).toBeDisabled();
  await invoke('identities.upsert', {
    identities: [{ kind: 'user', external_id: 'review-user', team_admin: true }],
  });
  await decide('keep', 'Original rotation');
  await expect(modal.getByRole('alert')).toContainText('changed while');
  await button('Cancel').click();
  await button('Refresh').click();
  await expect(page.getByText(/projects.*Team admin/)).toBeVisible();
  await button(/^Review User/).click();
  await decide('keep', 'Updated rotation');
  await expect(page.getByText('Access review recorded.')).toBeVisible();
  await page.getByLabel('Review state').selectOption('kept');
  await button(/^Review User/).click();
  await expect(modal.getByText('Updated rotation')).toBeVisible();
  await decide('remove_requested', 'Rotation ended');
  await expect(page.getByText('Removal requested. Access remains unchanged.')).toBeVisible();
  await expect(page.getByText(/No matches/)).toBeVisible();
  await button('Clear').click();
  await expect(page.getByText(/1 removal request/)).toBeVisible();
  expect(await desk.owner`select id from response_actions`).toHaveLength(0);
  expect(await desk.owner`select role from identities where id=${user}`).toMatchObject([
    { role: 'maintainer' },
  ]);
  expect(await desk.owner`select decision from governance_reviews order by id`).toEqual([
    { decision: 'keep' },
    { decision: 'remove_requested' },
  ]);
  await invoke('identities.upsert', {
    identities: [{ kind: 'user', external_id: 'review-user', role: null }],
  });
  await button('Refresh').click();
  await page.getByLabel('Review state').selectOption('changed');
  await expect(button(/^Review User/)).toBeVisible();
  await expect(page.getByText('maintainer', { exact: true })).toHaveCount(0);
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.reload();
  await button(/^Details User/).click();
  await expect(modal.getByText('Unspecified', { exact: true }).first()).toBeVisible();
  await expect(modal.getByText('Rotation ended')).toBeVisible();
  await expect(modal.getByLabel('Reason')).toHaveCount(0);
  await button('Close').click();
  await expect(button('Edit scope')).toHaveCount(0);
  expect(
    (await post('governance.scope_set', { version: 1, identity_ids: [], review_days: 90 })).status()
  ).toBe(403);
  await checkWidth();
});

test('metadata labels survive reload, can be cleared and reopen when the declared schema changes', async ({
  page,
  desk,
}) => {
  const { button, modal, invoke, checkWidth, open, decide } = reviewDesk(page, desk.origin);
  await open();
  await button('Data classes').click();
  await expect(page.getByText(/No database objects/)).toBeVisible();
  await button('Access reviews').click();
  await expect(page.getByText(/Choose internal user/)).toBeVisible();
  await button('Data classes').click();
  const asset = { kind: 'database_object', key: 'work-records', name: 'records' };
  await invoke('assets.upsert', {
    ...asset,
    attrs: { columns: [{ name: 'notes', type: 'text', example: 'hidden' }, false] },
  });
  await button('Refresh').click();
  await expect(page.getByText(/invalid metadata/)).toBeVisible();
  await button('Classify records / notes').click();
  await expect(modal.getByText(/Suggested class/)).toContainText('User content');
  await modal.getByLabel('Data class', { exact: true }).selectOption('contact');
  await expect(button('Save class')).toBeDisabled();
  await decide('contact', 'Member directory');
  await expect(page.getByText('Data class saved.')).toBeVisible();
  await page.reload();
  await button('Data classes').click();
  await page.getByLabel('Class source').selectOption('marked');
  await expect(page.getByText('1 to 1 of 1 matching entries')).toBeVisible();
  await button('Classify records / notes').click();
  await expect(modal.getByText('Member directory')).toBeVisible();
  await decide('automatic', 'Directory moved');
  await expect(page.getByText('Automatic classification restored.')).toBeVisible();
  await expect(page.getByText(/No matches/)).toBeVisible();
  await button('Clear').click();
  await button('Classify records').click();
  await decide('membership', 'Operator records');
  await expect(page.getByText('Data class saved.')).toBeVisible();
  await invoke('assets.upsert', { ...asset, attrs: { columns: ['notes', 'email'] } });
  await button('Refresh').click();
  await page.getByLabel('Class source').selectOption('changed');
  await expect(page.getByText('1 to 1 of 1 matching entries')).toBeVisible();
  await button('Classify records').click();
  await expect(modal.getByText(/Metadata changed/)).toBeVisible();
  await button('Cancel').click();
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.reload();
  await button('Data classes').click();
  await button('Details records / notes').click();
  await expect(modal.getByText('Directory moved')).toBeVisible();
  await expect(modal.getByLabel('Reason')).toHaveCount(0);
  await page.keyboard.press('Escape');
  await expect(modal).not.toBeVisible();
  await checkWidth();
});
test('a filtered export covers all matching pages and refuses stale content', async ({
  page,
  desk,
}) => {
  const { button, invoke, download, checkWidth, open } = reviewDesk(page, desk.origin);
  const columns = Array.from({ length: 112 }, (_, index) => ({
    name: 'field_' + String(index),
    type: 'text',
    sample: 'private-example',
  }));
  for (const name of ['invoice', 'refund'])
    await invoke('assets.upsert', {
      kind: 'database_object',
      key: name,
      name,
      attrs: { columns: [...columns, 'email'] },
    });
  await open();
  await button('Data classes').click();
  await expect(page.getByText('1 to 25 of 228 matching entries')).toBeVisible();
  await button('Next page').click();
  await expect(page.getByText('26 to 50 of 228 matching entries')).toBeVisible();
  await button('Previous page').click();
  await expect(page.getByText('1 to 25 of 228 matching entries')).toBeVisible();
  await page.getByLabel('Class', { exact: true }).selectOption('contact');
  await expect(page.getByText('1 to 2 of 2 matching entries')).toBeVisible();
  await button('Clear').click();
  await page.getByLabel('Table, column, type or asset').fill('field_');
  await button('Search').click();
  await expect(page.getByText('1 to 25 of 224 matching entries')).toBeVisible();
  const { name, content } = await download();
  expect(name).toBe('governance-data.json');
  expect(content).not.toContain('private-example');
  const file = z
    .object({ matching: z.literal(224), items: z.array(z.object({ id: z.string() })) })
    .parse(JSON.parse(content));
  expect(new Set(file.items.map((i) => i.id)).size).toBe(224);
  await desk.owner`update assets set last_seen_at=last_seen_at+interval '1 minute'`;
  await button('Export JSON').click();
  await expect(page.getByRole('alert')).toContainText('Export stopped');
  await button('Refresh').click();
  await expect(page.getByRole('alert')).toHaveCount(0);
  await checkWidth();
});

test('retry after a failed read, cancel export and page through the decision history', async ({
  page,
  desk,
}) => {
  const { button, modal, invoke, getId, open, decide } = reviewDesk(page, desk.origin);
  await invoke('identities.upsert', {
    identities: [{ kind: 'user', external_id: 'history-user', role: 'operator' }],
  });
  const id = await getId('history-user');
  await invoke('governance.scope_set', { identity_ids: [id], review_days: 7, version: 0 });
  const grants = '**/api/v1/capabilities/governance.grants';
  const loading = Promise.withResolvers<void>();
  await page.route(
    grants,
    async (route) => {
      await loading.promise;
      await route.abort();
    },
    { times: 1 }
  );
  await open();
  try {
    await expect(page.getByText('Loading inventory...')).toBeVisible();
  } finally {
    loading.resolve();
  }
  await expect(page.getByRole('alert')).toContainText('The request failed');
  await button('Refresh').click();
  await expect(button(/^Review User/)).toHaveCount(1);
  const hold = Promise.withResolvers<void>();
  let downloads = 0;
  page.on('download', () => {
    downloads++;
  });
  await page.route(
    grants,
    async (route) => {
      await hold.promise;
      await route.continue();
    },
    { times: 1 }
  );
  await button('Export JSON').click();
  const completed = page.waitForResponse(grants);
  try {
    await button('Cancel export').click();
  } finally {
    hold.resolve();
  }
  await completed;
  await button(/^Review User/).click();
  await decide('keep', 'First approval');
  await expect(page.getByText('Access review recorded.')).toBeVisible();
  expect(downloads).toBe(0);
  // Extra history in the isolated database exercises the second page.
  await desk.owner`insert into governance_reviews(kind,subject,revision,decision,reason,reviewer_id,reviewed_at,expires_at)
  select kind,subject,revision,decision,'Renewal '||n,reviewer_id,reviewed_at,expires_at
  from governance_reviews cross join generate_series(1,5) n`;
  await button('Refresh').click();
  await page.route('**/api/v1/capabilities/governance.history', (route) => route.abort(), {
    times: 1,
  });
  await button(/^Review User/).click();
  await button('Retry history').click();
  await expect(modal.getByText('Renewal 5')).toBeVisible();
  await button('Next page').click();
  await expect(modal.getByText('First approval')).toBeVisible();
  await button('Previous page').click();
  await expect(modal.getByText('Renewal 5')).toBeVisible();
  await button('Cancel').click();
  await expect(button(/^Review User/)).toBeFocused();
});

test('scope filtering, approval expiry and loss of privileges during a review', async ({
  page,
  desk,
}) => {
  const { button, modal, invoke, getId, download, open, decide } = reviewDesk(page, desk.origin);
  await invoke('identities.upsert', {
    identities: [
      {
        kind: 'api_key',
        external_id: 'job-permissions',
        attrs: { audience: 'build', scopes: ['submit', 'read'] },
      },
      { kind: 'user', external_id: 'operator-team', role: 'operator' },
    ],
  });
  const user = await getId('operator-team');
  const machine = await getId('job-permissions');
  await invoke('governance.scope_set', {
    version: 0,
    identity_ids: [user, machine],
    review_days: 5,
  });
  await open();
  await expect(page.getByText('1 to 2 of 2 matching entries')).toBeVisible();
  await page.getByLabel('Identity type').selectOption('api_key');
  await expect(page.getByText('1 to 1 of 1 matching entries')).toBeVisible();
  await button(/^Review API key/).click();
  await expect(modal.getByText('build', { exact: true })).toBeVisible();
  await expect(modal.getByText('submit', { exact: true })).toBeVisible();
  await decide('keep', 'Scheduled maintenance');
  await expect(page.getByText('Access review recorded.')).toBeVisible();
  const file = await download();
  expect(file.name).toBe('governance-grants.json');
  expect(file.content).toContain(machine);
  expect(file.content).not.toContain('job-permissions');
  expect(file.content).not.toContain(user);
  // Export should include only matching entries.
  const records = z
    .object({ items: z.array(z.object({ identity_id: z.guid() })) })
    .parse(JSON.parse(file.content));
  expect(records.items.map((item) => item.identity_id)).toEqual([machine]);
  await desk.owner`update governance_reviews set reviewed_at=now()-interval '6 days',expires_at=now()-interval '1 day'`;
  await page.getByLabel('Review state').selectOption('due');
  await expect(page.getByRole('listitem').filter({ hasText: 'Review expired' })).toHaveCount(1);
  await button(/^Review API key/).click();
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await decide('keep', 'Team confirmed');
  await expect(modal.getByRole('alert')).toContainText('not allowed');
  await button('Cancel').click();
  expect(await desk.owner`select id from governance_reviews`).toHaveLength(1);
});

test('concurrent scope edits, empty selection and incomplete inventories remain visible', async ({
  page,
  desk,
}) => {
  const { button, modal, invoke, getId, checkWidth, open } = reviewDesk(page, desk.origin);
  await invoke('identities.upsert', {
    identities: [
      { kind: 'user', external_id: 'on-break', attrs: { active: false } },
      { kind: 'user', external_id: 'pending', attrs: { last_active_at: 'invalid' } },
    ],
  });
  // While no identity is in scope, the warning below the toolbar repeats this button.
  const editScope = button('Edit scope').first();
  const inactive = await getId('on-break');
  const incomplete = await getId('pending');
  await open();
  await editScope.click();
  const ids = modal.getByLabel('Identity record IDs');
  await ids.fill(inactive);
  await invoke('governance.scope_set', {
    version: 0,
    identity_ids: [inactive, incomplete],
    review_days: 90,
  });
  await button('Save scope').click();
  await expect(modal.getByRole('alert')).toContainText('changed while');
  await button('Cancel').click();
  await button('Refresh').click();
  await expect(page.getByText('1 inactive or missing record omitted.')).toBeVisible();
  await expect(page.getByText('1 invalid metadata record omitted.')).toBeVisible();
  await expect(page.getByText(/No active records/)).toBeVisible();
  await editScope.click();
  await expect(ids).toHaveValue(inactive + '\n' + incomplete);
  await ids.fill('');
  await button('Save scope').click();
  await expect(page.getByText(/Choose internal user/)).toBeVisible();
  await page.reload();
  await expect(page.getByText(/Choose internal user/)).toBeVisible();
  await invoke('assets.upsert', {
    kind: 'database_object',
    key: 'forms',
    name: 'forms',
    attrs: { columns: Array.from({ length: 202 }, (_, n) => 'field_' + String(n)) },
  });
  await button('Data classes').click();
  await expect(page.getByText('1 table limited to the first 200 columns.')).toBeVisible();
  await desk.owner`insert into assets(kind,key,name)
       select 'database_object','more-'||n,'table-'||n from generate_series(1,2000)n`;
  await button('Refresh').click();
  await expect(page.getByText(/Counts and downloads cover only/)).toBeVisible();
  await checkWidth();
});

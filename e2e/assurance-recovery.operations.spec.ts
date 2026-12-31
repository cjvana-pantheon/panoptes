import { readFile } from 'node:fs/promises';
import type { Locator, Page, Route } from '@playwright/test';
import { z } from 'zod';
import { expect, test } from './desk.js';

const button = (root: Page | Locator, name: string | RegExp) =>
  root.getByRole('button', { name, exact: typeof name === 'string' });
const capability = (name: string) => '**/api/v1/capabilities/' + name;
const csf = 'NIST CSF 2.0';
const other = 'NIST SP 800-53 Rev. 5';
const control = { framework: csf, control_id: 'ID.AM-02' };
const controlRow = (page: Page) => button(page, /ID\.AM-02/);
const details = (page: Page) => page.getByRole('region', { name: 'Evidence for ID.AM-02' });
const day = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString().slice(0, 10);

// Seed a normal change with the signed-in test account while its earlier
// form is open, so conflict checks exercise the service's actual revisions.
async function update(page: Page, origin: string, name: string, data: object) {
  const reply = await page.request.post(origin + '/api/v1/capabilities/' + name, {
    headers: { origin },
    data,
  });
  expect(reply.status(), name).toBe(200);
}
function change(page: Page, origin: string, revision: number, fields: object) {
  return update(page, origin, 'controls.update', { ...control, revision, ...fields });
}
const submit = (reference: string) => ({
  action: 'submit',
  reference,
  summary: 'Release checklist',
  valid_through: day(14),
});

async function download(page: Page, label: string) {
  const waiting = page.waitForEvent('download');
  await button(page, label).click();
  const file = await waiting;
  return { name: file.suggestedFilename(), body: await readFile(await file.path(), 'utf8') };
}
async function fits(page: Page) {
  const widths = await page.evaluate(() =>
    [document.documentElement, ...document.querySelectorAll('dialog[open]')].map(
      (el) => el.scrollWidth - el.clientWidth
    )
  );
  expect(Math.max(...widths)).toBeLessThanOrEqual(1);
}

// Hold exactly one real local response. Always release it on an assertion
// failure so a fixture can stop cleanly. Later exports may request two batches.
async function held(
  page: Page,
  name: string,
  start: () => Promise<unknown>,
  check: () => Promise<void>,
  batch = 1
) {
  const path = capability(name);
  const release = Promise.withResolvers<void>();
  let requests = 0;
  const handler = async (route: Route) => {
    if (++requests === batch) await release.promise;
    await route.continue();
  };
  await page.route(path, handler);
  try {
    await start();
    await check();
    await expect.poll(() => requests).toBe(batch);
    const response = page.waitForResponse(path);
    release.resolve();
    await response;
  } finally {
    release.resolve();
    await page.unroute(path, handler);
  }
}
async function checkSaving(page: Page) {
  const dialog = page.getByRole('dialog');
  const busy = button(dialog, 'Saving...');
  await expect(busy).toHaveAttribute('aria-busy', 'true');
  await expect(button(dialog, 'Cancel')).toBeDisabled();
  await page.keyboard.press('Escape');
  await expect(dialog).toBeVisible();
  await page.mouse.click(1, 1);
  await expect(dialog).toBeVisible();
  await busy.press('Enter');
}

test('owner lookup discards stale choices and handles a concurrent assignment', async ({
  page,
  desk,
}) => {
  const people = await desk.owner<{ id: string }[]>`insert into accounts(email,display_name,role)
    values('old@example.test','Candidate','member'),('new@example.test','Candidate','member') returning id`;
  const first = people[0]!.id,
    second = people[1]!.id;
  const assign = button(page, 'Assign owner');
  const dialog = page.getByRole('dialog');
  const lookup = dialog.getByLabel('Find a team member');
  const picker = dialog.getByLabel('Control owner');
  const save = button(dialog, 'Save owner');
  await page.goto(desk.origin + '/controls');
  await controlRow(page).click();
  await assign.click();
  await expect(picker).toContainText('Candidate (' + first.slice(0, 8) + ')');
  await picker.selectOption(first);
  await page.keyboard.press('Escape');
  await expect(assign).toBeFocused();
  await assign.click();
  await picker.selectOption(second);
  await lookup.fill('Candidate');
  await expect(picker).toHaveValue('');
  await expect(save).toBeDisabled();
  await picker.selectOption(first);
  await desk.owner`update accounts set disabled_at=now() where id=${first}`;
  await save.click();
  await expect(dialog.getByRole('alert')).toBeVisible();
  await button(dialog, 'Cancel').click();
  await button(page, 'Refresh').click();
  await assign.click();
  await expect(picker.locator('option[value="' + first + '"]')).toHaveCount(0);
  await picker.selectOption(desk.accountId);
  await change(page, desk.origin, 0, { action: 'assign', owner_account_id: second });
  await save.click();
  await expect(dialog.getByRole('alert')).toContainText('changed while');
  await button(dialog, 'Reload control').click();
  await expect(controlRow(page)).toContainText('Candidate');
  await button(page, 'Change owner').click();
  await expect(picker.locator('option[value="' + second + '"]')).toBeDisabled();
  await picker.selectOption(desk.accountId);
  await held(
    page,
    'controls.update',
    () => save.click(),
    () => checkSaving(page)
  );
  await expect(controlRow(page)).toContainText('Operator');
  expect(
    await desk.app`select revision,owner_account_id from control_changes order by revision`
  ).toEqual([
    { revision: 1, owner_account_id: second },
    { revision: 2, owner_account_id: desk.accountId },
  ]);
});

test('return pending evidence, retry a date-only correction and dismiss expiry', async ({
  page,
  desk,
}) => {
  const record = submit('Checklist 4');
  await change(page, desk.origin, 0, record);
  await page.goto(desk.origin + '/controls');
  await controlRow(page).click();
  const dialog = page.getByRole('dialog');
  const note = dialog.getByLabel('Review note', { exact: true });
  const review = button(page, 'Review');
  await review.click();
  await note.fill('Discard this draft.');
  await page.keyboard.press('Escape');
  await expect(review).toBeFocused();
  await review.click();
  await expect(note).toHaveValue('');
  await dialog.getByLabel('Decision', { exact: true }).selectOption('return');
  await note.fill('  ');
  await expect(button(dialog, 'Request changes')).toBeDisabled();
  await note.fill('Extend the review date.');
  await held(
    page,
    'controls.update',
    () => button(dialog, 'Request changes').click(),
    () => checkSaving(page)
  );
  await expect(controlRow(page)).toContainText('Changes requested');
  await expect(details(page)).toContainText('Extend the review date.');
  await button(page, 'Correct').click();
  const until = dialog.getByLabel('Valid through (UTC)');
  const correct = button(dialog, 'Save correction');
  await expect(until).toHaveValue(record.valid_through);
  await expect(correct).toBeDisabled();
  const next = day(30);
  await until.fill(next);
  await page.route(capability('controls.update'), (route) => route.abort(), { times: 1 });
  await correct.click();
  await expect(dialog.getByRole('alert')).toContainText('request failed');
  await expect(until).toHaveValue(next);
  await expect(dialog.getByLabel('Evidence reference')).toHaveValue(record.reference);
  await correct.click();
  await expect(controlRow(page)).toContainText('Awaiting review');
  await review.click();
  await expect(dialog).toContainText('Valid through ' + next + ' UTC');
  await note.fill('Rechecked.');
  await button(dialog, 'Approve evidence').click();
  await expect(controlRow(page)).toContainText('Approved');
  const expire = button(page, 'Expire');
  await expire.click();
  await note.fill('Unused reason.');
  await button(dialog, 'Cancel').click();
  await expect(expire).toBeFocused();
  await expire.click();
  await expect(note).toHaveValue('');
  await note.focus();
  await page.keyboard.press('Tab');
  await expect(button(dialog, 'Cancel')).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(expire).toBeFocused();
  await page.reload();
  await expect(controlRow(page)).toContainText('Approved');
  await button(page, 'Correct').click();
  await expect(until).toHaveValue(next);
  await button(dialog, 'Cancel').click();
  await button(page, 'History').click();
  await expect(dialog.getByRole('listitem')).toHaveCount(4);
  await expect(dialog).toContainText('Requested changes');
  await expect(dialog).not.toContainText('Unused reason.');
  expect(await desk.app`select action from control_changes order by revision`).toEqual([
    { action: 'submit' },
    { action: 'return' },
    { action: 'correct' },
    { action: 'approve' },
  ]);
});

test('stale approval and immediate expiry reload the latest evidence', async ({ page, desk }) => {
  await change(page, desk.origin, 0, submit('Draft 1'));
  await page.goto(desk.origin + '/controls');
  await controlRow(page).click();
  const dialog = page.getByRole('dialog');
  const note = dialog.getByLabel('Review note', { exact: true });
  await button(page, 'Review').click();
  await note.fill('Earlier review.');
  await change(page, desk.origin, 1, { ...submit('Draft 2'), action: 'correct', slot: 1 });
  await button(dialog, 'Approve evidence').click();
  await expect(dialog.getByRole('alert')).toContainText('changed while');
  await button(dialog, 'Reload control').click();
  await expect(details(page)).toContainText('Draft 2');
  await expect(details(page)).not.toContainText('Earlier review.');
  await button(page, 'Expire').click();
  await note.fill('Earlier expiry.');
  await change(page, desk.origin, 2, {
    action: 'approve',
    slot: 1,
    review_note: 'Current review.',
  });
  await held(
    page,
    'controls.update',
    () => button(dialog, 'Expire now').click(),
    () => checkSaving(page)
  );
  await expect(dialog.getByRole('alert')).toContainText('changed while');
  await button(dialog, 'Reload control').click();
  await expect(details(page)).toContainText('Current review.');
  await expect(details(page)).not.toContainText('Earlier expiry.');
  await expect(controlRow(page)).toContainText('Approved');
  expect(await desk.app`select revision from control_changes`).toHaveLength(3);
  await button(page, 'Expire').click();
  await note.fill('Superseded document.');
  await button(dialog, 'Expire now').click();
  await expect(controlRow(page)).toContainText('Expired');
  await button(page, 'Correct').click();
  const date = dialog.getByLabel('Valid through (UTC)');
  const today = z.iso.date().parse(await date.getAttribute('min'));
  await expect(date).toHaveValue(
    new Date(Date.parse(today) + 89 * 86_400_000).toISOString().slice(0, 10)
  );
  await button(dialog, 'Cancel').click();
});

test('control summaries, inactive owners and fresh packets stay scoped to the framework', async ({
  page,
  desk,
}) => {
  const [account] = await desk.owner<{ id: string }[]>`insert into accounts(email,display_name,role)
    values('chair@example.test','Review chair','member') returning id`;
  const alter = (revision: number, fields: object) => change(page, desk.origin, revision, fields);
  await alter(0, { action: 'assign', owner_account_id: account!.id });
  await alter(1, submit('Reviewed'));
  await alter(2, { action: 'approve', slot: 1, review_note: 'Reviewed.' });
  await alter(3, submit('Retired'));
  await alter(4, { action: 'expire', slot: 2, review_note: 'Out of date.' });
  await alter(5, submit('Pending'));
  await alter(6, submit('Returned'));
  await alter(7, { action: 'return', slot: 4, review_note: 'More details.' });
  await page.goto(desk.origin + '/controls');
  const row = controlRow(page);
  const totals = page.getByText(/Approved evidence on/);
  await expect(totals).toContainText('1 of 6 controls');
  await expect(totals).toContainText('5 without an active owner');
  await expect(row).toContainText('Changes requested');
  await row.click();
  for (const status of ['Approved', 'Expired', 'Awaiting review', 'Changes requested']) {
    await expect(details(page).getByText(status, { exact: true })).toBeVisible();
  }
  await desk.owner`update accounts set disabled_at=now() where id=${account!.id}`;
  await alter(8, {
    ...submit('Returned'),
    action: 'correct',
    slot: 4,
    summary: 'Revised details.',
  });
  await button(page, 'Refresh').click();
  await expect(row).toContainText('Awaiting review');
  await expect(row).toContainText('(inactive)');
  await expect(totals).toContainText('6 without an active owner');
  await alter(9, { action: 'approve', slot: 3, review_note: 'Accepted.' });
  await alter(10, { action: 'approve', slot: 4, review_note: 'Accepted.' });
  await button(page, 'Refresh').click();
  await expect(row).toContainText('Expired');
  await expect(totals).toContainText('1 of 6 controls');
  const frameworks = page.getByLabel('Framework', { exact: true });
  await frameworks.selectOption(other);
  await expect(button(page, /CM-8/)).toContainText('No evidence');
  await expect(totals).toContainText('0 of 6 controls');
  await update(page, desk.origin, 'controls.update', {
    framework: other,
    control_id: 'CM-8',
    revision: 0,
    ...submit('Secondary register'),
  });
  const second = await download(page, 'Download packet');
  expect(second.body).toContain('Secondary register');
  expect(second.body).not.toContain('Revised details.');
  await frameworks.selectOption(csf);
  await expect(row).toContainText('Expired');
  await page.getByLabel('Search controls').fill('Reviewed');
  const first = await download(page, 'Download packet');
  expect(first.body).toContain('Revised details.');
  expect(first.body).toContain('RC.RP-03');
  expect(first.body).not.toContain('Secondary register');
  await fits(page);
});

test('grant paging, interrupted export and read-only permission details', async ({
  page,
  desk,
}) => {
  const users = await desk.owner<{ id: string }[]>`insert into identities(kind,external_id,role)
    select 'user','member-'||n,'editor' from generate_series(1,201)n returning id`;
  const [machine] = await desk.owner<
    { id: string }[]
  >`insert into identities(kind,external_id,attrs)
    values('api_key','build-access','{"scopes":["read"],"audience":"build"}') returning id`;
  const ids = users.map((user) => user.id);
  await update(page, desk.origin, 'governance.scope_set', {
    identity_ids: [...ids, machine!.id],
    review_days: 30,
    version: 0,
  });
  await page.goto(desk.origin + '/governance');
  const type = page.getByLabel('Identity type');
  await type.selectOption('user');
  const next = button(page, 'Next page');
  // Verify every subject and ensure the counter never identifies a different page.
  const labels = ids.toSorted().map((id) => 'Review User ' + id.slice(0, 8));
  async function checkPage(start: number) {
    const last = Math.min(start + 24, 201);
    await expect(page.getByText(start + ' to ' + last + ' of 201 matching entries')).toBeVisible();
    await expect
      .poll(() =>
        button(page, /^Review User/).evaluateAll((nodes) =>
          nodes.map((el) => el.getAttribute('aria-label'))
        )
      )
      .toEqual(labels.slice(start - 1, last));
  }
  await checkPage(1);
  // Record intermediate commits too. A settled assertion alone misses a new
  // range paired with old rows for one frame before an effect starts loading.
  const mismatch = await page.evaluateHandle((first) => {
    let stale = false;
    const observer = new MutationObserver(() => {
      if (
        document.body.textContent.includes('26 to 50 of 201 matching entries') &&
        document.querySelector('button[aria-label^="Review User "]')?.getAttribute('aria-label') !==
          first
      )
        stale = true;
    });
    observer.observe(document.body, { subtree: true, childList: true, characterData: true });
    return () => {
      observer.disconnect();
      return stale;
    };
  }, labels[25]!);
  await held(
    page,
    'governance.grants',
    () => next.click(),
    async () => {
      await expect(page.getByText('Loading inventory...')).toBeVisible();
      await expect(button(page, /^Review User/)).toHaveCount(0);
      await expect(page.getByText(/of 201 matching entries/)).toHaveCount(0);
    }
  );
  await checkPage(26);
  expect(await mismatch.evaluate((read) => read()), 'old records under a new counter').toBe(false);
  await mismatch.dispose();
  await button(page, 'Previous page').click();
  await checkPage(1);
  await expect(button(page, 'Previous page')).toBeDisabled();
  let files = 0;
  page.on('download', () => files++);
  await held(
    page,
    'governance.grants',
    () => button(page, 'Export JSON').click(),
    async () => {
      await expect(button(page, 'Exporting 200 / 201')).toBeVisible();
      await desk.owner`update identities set role='auditor' where id=${users[0]!.id}`;
    },
    2
  );
  await expect(page.getByRole('alert')).toContainText('Export stopped');
  expect(files).toBe(0);
  await button(page, 'Refresh').click();
  await checkPage(1);
  for (let start = 26; start <= 201; start += 25) {
    await next.click();
    await checkPage(start);
  }
  await expect(next).toBeDisabled();
  await expect(type).toHaveValue('user');
  const file = await download(page, 'Export JSON');
  expect(file.name).toBe('governance-grants.json');
  expect(file.body).not.toContain(machine!.id);
  expect(file.body).not.toContain('identity_ids');
  const exported = z
    .object({ items: z.array(z.object({ identity_id: z.guid() })).length(201) })
    .parse(JSON.parse(file.body));
  expect(new Set(exported.items.map((item) => item.identity_id))).toEqual(new Set(ids));
  await type.selectOption('api_key');
  await button(page, /^Review API key/).click();
  const modal = page.getByRole('dialog');
  await modal.getByLabel('Decision', { exact: true }).selectOption('keep');
  await modal.getByLabel('Reason').fill('Build responsibilities');
  await held(
    page,
    'governance.attest',
    () => button(modal, 'Record decision').click(),
    () => checkSaving(page)
  );
  await expect(page.getByText('Access review recorded.')).toBeVisible();
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.reload();
  await type.selectOption('api_key');
  const show = button(page, /^Details API key/);
  await show.click();
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByText('build', { exact: true })).toBeVisible();
  await expect(dialog.getByText('read', { exact: true })).toBeVisible();
  await expect(dialog).toContainText('Build responsibilities');
  await expect(dialog).not.toContainText('build-access');
  await page.keyboard.press('Escape');
  await expect(show).toBeFocused();
  await show.click();
  await expect(dialog.getByLabel('Reason')).toHaveCount(0);
  await button(dialog, 'Close').click();
  await expect(show).toBeFocused();
});

test('discard scope and decision drafts, shorten review time and honor the original expiry', async ({
  page,
  desk,
}) => {
  const until = new Date(Date.now() + 10 * 86_400_000).toISOString();
  const [user] = await desk.owner<
    { id: string }[]
  >`insert into identities(kind,external_id,role,attrs)
    values('user','team','reviewer',${desk.owner.json({ expires_at: until })}) returning id`;
  await page.goto(desk.origin + '/governance');
  // While no identity is in scope, the warning below the toolbar repeats this button.
  const edit = button(page, 'Edit scope').first();
  const dialog = page.getByRole('dialog');
  const ids = dialog.getByLabel('Identity record IDs');
  const interval = dialog.getByLabel('Review interval in days');
  const save = button(dialog, 'Save scope');
  await edit.click();
  await ids.fill(user!.id);
  await interval.fill('30');
  await page.keyboard.press('Escape');
  await expect(edit).toBeFocused();
  await edit.click();
  await expect(ids).toHaveValue('');
  await expect(interval).toHaveValue('90');
  await ids.fill(user!.id.toUpperCase());
  await interval.fill('30');
  await held(
    page,
    'governance.scope_set',
    () => save.click(),
    () => checkSaving(page)
  );
  const review = button(page, /^Review User/);
  await review.click();
  const reason = dialog.getByLabel('Reason');
  const decision = dialog.getByLabel('Decision', { exact: true });
  await decision.selectOption('remove_requested');
  await reason.fill('Discard this request.');
  await page.keyboard.press('Escape');
  await expect(review).toBeFocused();
  await review.click();
  await expect(reason).toHaveValue('');
  await expect(decision).toHaveValue('');
  await decision.selectOption('keep');
  await reason.fill('Routine review');
  await button(dialog, 'Record decision').click();
  await expect(page.getByText('Access review recorded.')).toBeVisible();
  const records = await desk.owner<
    { expires_at: Date; reviewed_at: Date }[]
  >`select expires_at,reviewed_at from governance_reviews`;
  expect(records).toHaveLength(1);
  const original = records[0]!;
  expect(original.expires_at.toISOString()).toBe(until);
  const due = (iso: string) =>
    page.evaluate(
      (value) =>
        'Due ' +
        new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(
          new Date(value)
        ),
      iso
    );
  const deadline = page.getByText(/^Due /);
  await expect(deadline).toHaveText(await due(until));
  const shorter = new Date(original.reviewed_at.getTime() + 2 * 86_400_000).toISOString();
  for (const [days, expected] of [
    ['2', shorter],
    ['365', until],
  ] as const) {
    await edit.click();
    await interval.fill(days);
    await save.click();
    await expect(page.getByText(new RegExp('Every ' + days + ' days'))).toBeVisible();
    await expect(deadline).toHaveText(await due(expected));
  }
  await page.reload();
  await expect(deadline).toHaveText(await due(until));
});

test('cancel data exports directly and by switching views, then read the table as a member', async ({
  page,
  desk,
}) => {
  const columns = Array.from({ length: 112 }, (_, n) => 'field_' + String(n));
  for (const name of ['invoice', 'refund']) {
    await update(page, desk.origin, 'assets.upsert', {
      kind: 'database_object',
      key: name,
      name,
      attrs: { columns },
    });
  }
  await page.goto(desk.origin + '/governance');
  const data = button(page, 'Data classes');
  const total = page.getByText('1 to 25 of 226 matching entries');
  const start = () => button(page, 'Export JSON').click();
  const progress = button(page, 'Exporting 200 / 226');
  let downloads = 0;
  page.on('download', () => downloads++);
  await data.click();
  await expect(total).toBeVisible();
  await held(
    page,
    'governance.data',
    start,
    async () => {
      await expect(progress).toBeVisible();
      await button(page, 'Cancel export').click();
    },
    2
  );
  await expect(button(page, 'Export JSON')).toBeEnabled();
  await held(
    page,
    'governance.data',
    start,
    async () => {
      await expect(progress).toBeVisible();
      await button(page, 'Access reviews').click();
      await expect(button(page, 'Edit scope').first()).toBeVisible();
    },
    2
  );
  await data.click();
  await expect(total).toBeVisible();
  expect(downloads).toBe(0);
  const file = await download(page, 'Export JSON');
  expect(z.object({ matching: z.literal(226) }).safeParse(JSON.parse(file.body)).success).toBe(
    true
  );
  expect(downloads).toBe(1);
  await button(page, 'Classify invoice').click();
  const form = page.getByRole('dialog');
  await form.getByLabel('Data class', { exact: true }).selectOption('contact');
  await form.getByLabel('Reason').fill('Invoice contact details');
  await button(form, 'Save class').click();
  await expect(page.getByText('Data class saved.')).toBeVisible();
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.reload();
  await data.click();
  const filter = page.getByLabel('Class', { exact: true });
  await filter.selectOption('contact');
  const open = button(page, 'Details invoice');
  await open.click();
  const dialog = page.getByRole('dialog');
  await expect(dialog).toContainText('112 declared columns');
  await expect(dialog).toContainText('Suggested class');
  await expect(dialog).toContainText('Invoice contact details');
  await expect(dialog.getByLabel('Reason')).toHaveCount(0);
  await fits(page);
  await button(dialog, 'Close').click();
  await expect(open).toBeFocused();
  await expect(filter).toHaveValue('contact');
});

test('stale classifications, history retry, long decisions and a reviewer role change', async ({
  page,
  desk,
}) => {
  const asset = (type: string) =>
    update(page, desk.origin, 'assets.upsert', {
      kind: 'database_object',
      key: 'forms',
      name: 'forms',
      attrs: { columns: [{ name: 'notes', type }] },
    });
  await asset('text');
  await page.goto(desk.origin + '/governance');
  await button(page, 'Data classes').click();
  const classify = button(page, 'Classify forms / notes');
  const dialog = page.getByRole('dialog');
  const choice = dialog.getByLabel('Data class', { exact: true });
  const reason = dialog.getByLabel('Reason');
  const save = button(dialog, 'Save class');
  await classify.click();
  await choice.selectOption('contact');
  await reason.fill('Old declaration.');
  await asset('varchar');
  await save.click();
  await expect(dialog.getByRole('alert')).toContainText('changed while');
  await expect(reason).toHaveValue('Old declaration.');
  await button(dialog, 'Cancel').click();
  await button(page, 'Refresh').click();
  await classify.click();
  await expect(dialog).toContainText('Declared type varchar');
  await choice.selectOption('contact');
  await reason.fill('First review');
  await held(
    page,
    'governance.classify',
    () => save.click(),
    () => checkSaving(page)
  );
  await expect(page.getByText('Data class saved.')).toBeVisible();
  await desk.owner`insert into governance_reviews(kind,subject,revision,decision,reason,reviewer_id,reviewed_at,expires_at)
    select kind,subject,revision,decision,'Renewal '||n||' '||repeat(E'Review notes\n',70),reviewer_id,reviewed_at,expires_at
    from governance_reviews cross join generate_series(1,5)n`;
  await button(page, 'Refresh').click();
  await page.route(capability('governance.history'), (route) => route.abort(), { times: 1 });
  await classify.click();
  const history = dialog.getByRole('region', { name: 'Decision history' });
  await expect(history.getByRole('alert')).toBeVisible();
  await button(history, 'Retry history').click();
  await expect(history.getByText(/^Renewal 5/)).toBeVisible();
  await choice.selectOption('automatic');
  await reason.fill('Latest declaration');
  await button(history, 'Next page').click();
  await expect(history.getByText('First review')).toBeVisible();
  await expect(history.getByRole('listitem')).toHaveCount(1);
  await expect(history).toContainText(desk.accountId.slice(0, 8));
  await expect(button(history, 'Next page')).toBeDisabled();
  await button(history, 'Previous page').click();
  await expect(history.getByText(/^Renewal 5/)).toBeVisible();
  await expect(reason).toHaveValue('Latest declaration');
  await expect(history.getByRole('listitem')).toHaveCount(5);
  await expect(history.getByRole('listitem').first()).toContainText('Renewal 5');
  await fits(page);
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await save.click();
  await expect(dialog.getByRole('alert')).toContainText('not allowed');
  await button(dialog, 'Cancel').click();
  await page.reload();
  await button(page, 'Data classes').click();
  await expect(classify).toHaveCount(0);
  await button(page, 'Details forms / notes').click();
  await expect(history.getByText(/^Renewal 5/)).toBeVisible();
  await expect(reason).toHaveCount(0);
  await button(dialog, 'Close').click();
  expect(await desk.owner`select id from governance_reviews`).toHaveLength(6);
});

const editor = (page: Page) => page.getByLabel('Rule JSON');
const picker = (page: Page) => page.getByLabel(/^Application rule/);

async function checkRuleBusy(page: Page, name: string) {
  const busy = button(page, name);
  await expect(busy).toHaveAttribute('aria-busy', 'true');
  await expect(busy).toBeFocused();
  await expect(picker(page)).toBeDisabled();
  await expect(page.getByLabel('Saved version')).toBeDisabled();
  await expect(editor(page)).not.toBeEditable();
  await expect(button(page, 'Refresh')).toBeDisabled();
  await busy.press('Enter');
}

test('an out-of-date rule draft cannot overwrite a newer version and retrying keeps one revision', async ({
  page,
  desk,
}) => {
  await page.goto(desk.origin + '/detections');
  await picker(page).selectOption('repeated_exports');
  const draft = editor(page);
  await expect(draft).toHaveValue(/repeated_exports/);
  const copy = (await draft.inputValue()).replace('repeated_exports', 'team_exports');
  const check = button(page, 'Test examples');
  const save = button(page, 'Save version');
  const version = page.getByLabel('Saved version');
  await draft.fill(copy);
  await check.click();
  await button(page, 'Save a copy').click();
  await expect(picker(page)).toHaveValue('team_exports');
  await expect(draft).toHaveValue(/team_exports/);
  const local = copy.replace('Export volume', 'Unsubmitted draft');
  await draft.fill(local);
  await check.click();
  await expect(save).toBeEnabled();
  const otherChange = copy.replace('Export volume', 'Reviewed by another editor');
  await update(page, desk.origin, 'detections.save', {
    document: z.record(z.string(), z.unknown()).parse(JSON.parse(otherChange)),
    expected_version: 1,
  });
  await save.click();
  await expect(page.getByRole('alert')).toContainText('changed while');
  await expect(draft).toHaveValue(local);
  await expect(button(page, 'Refresh')).toBeDisabled();
  await button(page, 'Discard changes').click();
  await button(page, 'Refresh').click();
  await expect(version).toHaveValue('2');
  await expect(draft).toHaveValue(/Reviewed by another editor/);
  await draft.fill(
    (await draft.inputValue()).replace('Reviewed by another editor', 'Final review')
  );
  await check.click();
  await held(
    page,
    'detections.save',
    () => save.click(),
    () => checkRuleBusy(page, 'Saving...')
  );
  await expect(version).toHaveValue('3');
  await expect(draft).toHaveValue(/Final review/);
  await draft.fill((await draft.inputValue()) + '\n');
  await check.click();
  await save.click();
  await expect(page.getByText('This version is already saved.')).toBeVisible();
  await page.reload();
  await picker(page).selectOption('team_exports');
  await expect(version).toHaveValue('3');
  await expect(version.locator('option')).toHaveCount(3);
  await version.selectOption('2');
  await expect(draft).toHaveValue(/Reviewed by another editor/);
  await version.selectOption('3');
  await expect(draft).toHaveValue(/Final review/);
});

test('members can check long drafts without changing saved results and queue one bounded interval', async ({
  page,
  desk,
}) => {
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.goto(desk.origin + '/detections');
  await picker(page).selectOption('repeated_exports');
  const draft = editor(page);
  const validate = button(page, 'Validate');
  const check = button(page, 'Test examples');
  const record = button(page, 'Record example results');
  await expect(draft).toHaveValue(/repeated_exports/);
  await expect(button(page, /^(Enable rule|Pause rule|Save a copy|Save version)$/)).toHaveCount(0);
  await expect(page.getByText('No result recorded')).toBeVisible();
  const original = await draft.inputValue();
  const local = original
    .replace('"repeat": 5', '"repeat": 4')
    .replace(
      'At least five exports by one account in 30 minutes.',
      'Routine activity review. '.repeat(24)
    );
  await draft.fill(local);
  const columns = await page.getByRole('region', { name: 'Selected rule' }).evaluate((el) => {
    const boxes = Array.from(el.children, (node) => node.getBoundingClientRect());
    return { wide: innerWidth >= 1280, sideBySide: boxes[1]!.left >= boxes[0]!.right };
  });
  expect(columns.sideBySide).toBe(columns.wide);
  await expect(record).toBeDisabled();
  expect(await draft.evaluate((el) => el.scrollHeight > el.clientHeight)).toBe(true);
  await draft.press('Control+End');
  expect(await draft.evaluate((el) => el.scrollTop)).toBeGreaterThan(0);
  await fits(page);
  await held(
    page,
    'detections.validate',
    () => validate.click(),
    () => checkRuleBusy(page, 'Validating...')
  );
  await expect(page.getByText('Rule format is valid.')).toBeVisible();
  await page.route(capability('detections.test'), (route) => route.abort(), { times: 1 });
  await check.click();
  await expect(page.getByRole('alert')).toContainText('request failed');
  await expect(draft).toHaveValue(local);
  await held(
    page,
    'detections.test',
    () => check.click(),
    () => checkRuleBusy(page, 'Testing...')
  );
  await expect(page.getByText('Check the rule and examples.')).toBeVisible();
  await expect(page.getByText('Review needed · Failed · 0 alerts')).toBeVisible();
  await expect(page.getByText('No result recorded')).toBeVisible();
  await draft.fill(local.replace('"repeat": 4', '"repeat": 5'));
  await expect(page.getByText('Check the rule and examples.')).toHaveCount(0);
  await check.click();
  await expect(page.getByText('All examples passed.')).toBeVisible();
  await expect(page.getByText('No result recorded')).toBeVisible();
  await button(page, 'Discard changes').click();
  await expect(draft).toHaveValue(original);
  await expect(page.getByText('Check the rule and examples.')).toHaveCount(0);
  await held(
    page,
    'detections.replay',
    () => record.click(),
    () => checkRuleBusy(page, 'Checking...')
  );
  await expect(page.getByText('All saved examples passed. Result recorded.')).toBeVisible();
  await expect(page.getByText(/^Passed \//)).toBeVisible();
  await page.getByText('Evaluate stored activity').click();
  const from = page.getByLabel('From (local)');
  const until = page.getByLabel('Until (local)');
  const queue = button(page, 'Queue evaluation');
  // Preserve an exact 92-day interval across time zones and clock changes.
  const bounds = await page.evaluate(() => {
    const start = Date.UTC(2025, 3, 2, 10);
    const local = (ms: number) =>
      new Date(ms - new Date(ms).getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
    const end = start + 92 * 86_400_000;
    return { start: local(start), end: local(end), over: local(end + 60_000) };
  });
  await from.fill(bounds.start);
  await until.fill(bounds.over);
  await expect(page.getByRole('alert')).toContainText('92 days');
  await expect(queue).toBeDisabled();
  await until.fill(bounds.end);
  await held(
    page,
    'detections.run',
    () => queue.click(),
    async () => {
      await checkRuleBusy(page, 'Queueing...');
      await expect(from).not.toBeEditable();
      await expect(until).not.toBeEditable();
    }
  );
  await expect(page.getByText('Range queued for evaluation.')).toBeVisible();
  await queue.click();
  await expect(page.getByText('This range is already queued.')).toBeVisible();
  await page.reload();
  await picker(page).selectOption('repeated_exports');
  await expect(draft).toHaveValue(original);
  await expect(page.getByText(/^Passed \//)).toBeVisible();
});

import { readFile } from 'node:fs/promises';
import { z } from 'zod';
import { expect, test } from './desk.js';
import { invoke } from '@panoptes/capabilities';
import type { Sql } from '@panoptes/db';
import type { Locator, Page } from '@playwright/test';

const button = (scope: Locator | Page, name: string) =>
  scope.getByRole('button', { name, exact: true });

async function records(db: Sql, admin: string, heldByMember = false) {
  const [other] = await db<{ id: string }[]>`insert into accounts(display_name,email,role)
    values('Shift reviewer','reviewer@example.test','member') returning id`;
  if (!other) throw new Error('Missing reviewer');
  const initial = heldByMember ? other.id : admin;
  const [incident] = await db<
    { id: string }[]
  >`insert into cases(title,written_by_kind,severity,assignee_account_id)
    values('Shift notes','system','high',${initial}) returning id`;
  const ctx = {
    db,
    actor: { kind: 'account' as const, id: admin, scopes: ['admin' as const] },
    now: () => new Date(),
  };
  const source = { repository: 'demo/shop', workspace: 'apps/cart' };
  const input = {
    ...source,
    branch: 'main',
    commit_sha: 'a'.repeat(40),
    report: JSON.stringify({
      format: 'issues-v1',
      tool: 'Quality',
      issues: [{ rule: 'form-label', path: 'src/cart.ts', line: 3, severity: 'high' }],
    }),
  };
  const { digest } = z
    .object({ digest: z.string() })
    .parse(await invoke(ctx, 'intake.preview', input));
  await invoke(ctx, 'intake.apply', { ...input, digest });
  const [finding] = await db<{ id: string }[]>`select id from findings`;
  if (!incident || !finding) throw new Error('Missing tickets');
  await invoke(ctx, 'findings.assign', { id: finding.id, owner_account_id: initial });
  if (heldByMember) {
    await invoke(ctx, 'services.register', {
      name: 'Store',
      criticality: 'high',
      sensitivity: 'internal',
      initial_workspace: source,
      owner_account_id: admin,
    });
  }
  return { other: other.id, incident: incident.id, finding: finding.id, admin: ctx };
}

for (const kind of ['case', 'finding'] as const) {
  test(
    kind + ' release preserves a concurrent handoff and offers the latest owner',
    async ({ page, desk }) => {
      const { other, incident, finding, admin } = await records(desk.app, desk.accountId);
      const ctx = {
        db: desk.app,
        actor: { kind: 'account' as const, id: other, scopes: ['triage' as const] },
        now: () => new Date(),
      };

      const isCase = kind === 'case';
      const id = isCase ? incident : finding;
      const history = page.getByRole('region', { name: 'Case history and handoff' });
      if (isCase) {
        await desk.app`insert into case_notes(case_id,body,author_kind)
          select ${id},'Activity ' || n,'system' from generate_series(1,6) n`;
      }
      await page.goto(desk.origin + '/' + kind + 's/' + id);
      const release = button(page, isCase ? 'Unassign me' : 'Clear owner');
      await expect(release).toBeVisible();
      if (isCase) await expect(button(history, 'Later entries')).toBeEnabled();
      const draft = page.getByRole('textbox', {
        name: isCase ? 'New note' : 'Comment',
        exact: true,
      });
      const message = '  Check the handoff.\nKeep the current notes.  ';
      const reason = page.getByRole('textbox', { name: 'Reason', exact: true });
      const statusChoice = page.getByRole('combobox', { name: 'New status', exact: true });
      await draft.fill(message);
      if (!isCase) {
        await statusChoice.selectOption('triaged');
        await reason.fill('  Review with the next shift.  ');
      }
      await invoke(ctx, isCase ? 'cases.update' : 'findings.assign', {
        id,
        [isCase ? 'assignee_account_id' : 'owner_account_id']: other,
      });
      if (isCase) {
        // A handoff also changes the history revision. Exercise both conflicts together.
        await button(history, 'Later entries').click();
        await expect(history).toContainText('History changed.');
      }
      const saved = page.waitForResponse((res) =>
        res.url().endsWith('/' + (isCase ? 'cases.update' : 'findings.assign'))
      );
      await release.press('Enter');
      const status = (await saved).status();
      const read = () =>
        isCase
          ? desk.app`select assignee_account_id as owner from cases where id=${id}`
          : desk.app`select owner_account_id as owner from findings where id=${id}`;
      expect((await read())[0]?.owner === other).toBe(true);
      expect(status).toBe(409);
      if (isCase) {
        const controls = page.getByRole('region', { name: 'Change the case' });
        await expect(controls.getByRole('alert')).toContainText('owner changed');
        await expect(history.getByRole('alert')).toContainText('changed while');
        await expect(release).toBeDisabled();
        await button(history, 'Refresh history').click();
        await expect(history.getByLabel('History filter')).toBeEnabled();
        await expect(history.getByRole('alert')).toHaveCount(0);
      }
      await expect(page.getByRole('alert')).toContainText('owner changed');
      await expect(release).toBeDisabled();
      await page.route('**/capabilities/' + kind + 's.get', (route) => route.abort(), { times: 1 });
      await button(page, 'Refresh owner').press('Enter');
      await expect(draft).toBeHidden();
      const fresh = page.waitForResponse('**/capabilities/' + kind + 's.get');
      await button(page, 'Retry').press('Enter');
      expect((await fresh).ok()).toBe(true);
      await expect(draft).toHaveValue(message);
      if (isCase) {
        await expect(page.getByTestId('case-assignee')).toHaveText('Shift reviewer');
      } else {
        await expect(page.getByText('Account ' + other.slice(0, 8), { exact: true })).toBeVisible();
        await expect(reason).toHaveValue('  Review with the next shift.  ');
        await expect(statusChoice).toHaveValue('triaged');
      }
      const takeover = button(page, 'Assign to me');
      await expect(takeover).toBeEnabled();
      await expect(page.getByRole('alert')).toHaveCount(0);
      await takeover.click();
      await expect(release).toBeEnabled();
      await expect(draft).toHaveValue(message);
      await page.reload();
      await expect(draft).toHaveValue('');
      if (!isCase) await expect(reason).toHaveValue('');
      await release.click();
      await expect(takeover).toBeVisible();
      expect(await read()).toEqual([{ owner: null }]);

      // The prior owner is still on record when access returns between viewing and taking over.
      await invoke(ctx, 'workflow.claim', { id, kind });
      const change = { id: other, was_role: 'member' };
      await invoke(admin, 'people.update', { ...change, was_active: true, operation: 'suspend' });
      await page.reload();
      const inactive = page.getByText('Unassigned (inactive owner)', { exact: true });
      await expect(inactive).toBeVisible();
      await invoke(admin, 'people.update', { ...change, was_active: false, operation: 'restore' });
      await takeover.click();
      await expect(page.getByRole('alert')).toContainText('owner changed');
      expect((await read())[0]?.owner === other).toBe(true);
      await button(page, 'Refresh owner').click();
      await expect(inactive).toHaveCount(0);
      await expect(takeover).toBeEnabled();
    }
  );

  test(
    kind + ' drops unsent edits after a refused read, navigation or role change',
    async ({ page, desk }) => {
      const { incident, finding } = await records(desk.app, desk.accountId);
      const isCase = kind === 'case';
      const path = desk.origin + '/' + kind + 's/' + (isCase ? incident : finding);
      const detail = '**/capabilities/' + kind + 's.get';
      const draft = page.getByRole('textbox', {
        name: isCase ? 'New note' : 'Comment',
        exact: true,
      });
      const reason = page.getByRole('textbox', { name: 'Reason', exact: true });
      const release = isCase ? 'Unassign me' : 'Clear owner';
      await page.goto(path);
      for (const [code, status, action] of [
        ['forbidden', 403, release],
        ['not_found', 404, 'Assign to me'],
        [null, 403, release],
        [null, 404, 'Assign to me'],
      ] as const) {
        await draft.fill('Unsent edit');
        if (!isCase) await reason.fill('Unsent reason');
        await page.route(
          detail,
          (r) => r.fulfill(code ? { status, json: { error: { code } } } : { status }),
          {
            times: 1,
          }
        );
        await button(page, action).click();
        await expect(page.getByRole('alert')).toContainText(
          status === 403 ? 'not allowed' : 'unavailable'
        );
        await expect(page.locator('textarea')).toHaveCount(0);
        await button(page, 'Retry').click();
        await expect(draft).toHaveValue('');
        if (!isCase) await expect(reason).toHaveValue('');
      }
      await draft.fill('Only on this ticket');
      await page
        .getByRole('link', { name: isCase ? 'Back to cases' : 'Back to findings', exact: true })
        .click();
      await expect(draft).toHaveCount(0);
      await page.goBack();
      await expect(draft).toHaveValue('');

      await draft.fill('Only for this role');
      await page.route(detail, (r) => r.abort(), { times: 1 });
      await button(page, release).click();
      await expect(button(page, 'Retry')).toBeVisible();
      await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
      await page.evaluate(() =>
        window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }))
      );
      await expect(page.getByRole('heading', { name: 'Rundown', level: 1 })).toBeVisible();
      await expect(page.locator('textarea')).toHaveCount(0);
      await page.goto(path);
      await expect(draft).toHaveValue('');
    }
  );
}

test('suspension makes retained tickets available and restoration respects a claim', async ({
  page,
  desk,
}) => {
  const { other, incident, finding } = await records(desk.app, desk.accountId, true);
  const team = await page.context().newPage();
  await team.goto(desk.origin + '/people');
  const member = team.getByRole('listitem').filter({ hasText: 'Shift reviewer' });
  async function changeAccess(action: 'Suspend access' | 'Restore access') {
    await button(member, `${action} for Shift reviewer`).click();
    const dialog = team.getByRole('dialog');
    await expect(dialog).toContainText('reactivates remaining assignments');
    await expect(dialog).toContainText('Reassigned tickets stay with their new owners');
    expect(await dialog.evaluate((el) => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
    await button(dialog, action).press('Enter');
    await expect(
      button(
        member,
        `${action === 'Suspend access' ? 'Restore access' : 'Suspend access'} for Shift reviewer`
      )
    ).toBeVisible();
  }
  await changeAccess('Suspend access');
  const inactive = 'Unassigned (inactive owner)';
  const main = page.getByRole('main');
  await page.goto(desk.origin + '/cases');
  await expect(main.getByText(inactive, { exact: true })).toBeVisible();
  await main.getByRole('link', { name: /Shift notes/ }).click();
  await expect(main.getByTestId('case-assignee')).toHaveText(inactive);
  await expect(button(main, 'Assign to me')).toBeEnabled();

  await page.goto(desk.origin + '/workspaces');
  await main.getByLabel('Show', { exact: true }).selectOption('unassigned');
  await button(main, 'Search').click();
  await expect(main.getByText(/Finding owners.*None assigned/)).toBeVisible();
  await expect(main.locator('dl div').filter({ hasText: 'Unassigned' }).locator('dd')).toHaveText(
    '1'
  );

  await page.goto(desk.origin + '/services');
  await main.getByLabel('Show', { exact: true }).selectOption('attention');
  await expect(main.locator('[data-count="unassigned"] dd')).toHaveText('1');

  await page.goto(desk.origin + '/overview');
  await expect(main.locator('.priority-owner')).toHaveText(['Unassigned', 'Unassigned']);
  await main.getByRole('button', { name: /Unassigned 2 Find an owner/ }).click();
  await expect(button(page, 'Unassigned')).toHaveAttribute('aria-pressed', 'true');
  const queue = main.getByRole('list', { name: 'Active tickets' });
  await expect(queue.getByText(inactive, { exact: true })).toHaveCount(2);
  await button(main, 'All work').press('Enter');
  await expect(queue.getByText(inactive, { exact: true })).toHaveCount(2);
  await button(main, 'Unassigned').press('Enter');
  const search = main.getByLabel('Search work');
  await search.fill('Shift reviewer');
  await expect(main.getByText('No tickets match these filters.')).toBeVisible();
  await expect(button(main, 'Export JSON')).toBeDisabled();
  await button(main, 'Reset filters').click();
  await expect(queue.getByText(inactive, { exact: true })).toHaveCount(2);
  async function exportQueue(): Promise<unknown> {
    const download = page.waitForEvent('download');
    await button(main, 'Export JSON').click();
    const file = await download;
    const json: unknown = JSON.parse(await readFile(await file.path(), 'utf8'));
    await file.delete();
    return json;
  }
  const hidden = { owner_account_id: other, owner_inactive: true, owner_name: null };
  expect(await exportQueue()).toMatchObject({ tickets: [hidden, hidden] });

  const target = queue
    .getByRole('listitem')
    .filter({ has: page.locator('a[href="/findings/' + finding + '"]') });
  await target.getByRole('link').click();
  await expect(main.getByText(inactive, { exact: true })).toBeVisible();
  await expect(button(main, 'Assign to me')).toBeEnabled();
  await page.goBack();
  await button(target, 'Claim').press('Enter');
  await expect(main.getByText(/Assigned to you. Open Mine/)).toBeVisible();
  await expect(queue.getByRole('listitem')).toHaveCount(1);
  await expect(queue).toContainText('Shift notes');

  // The other tab restores the account while the queue still shows the suspended owner.
  await changeAccess('Restore access');
  await button(queue, 'Claim').click();
  await expect(main.getByRole('alert')).toContainText('changed while');
  await button(main, 'Refresh').click();
  await expect(main.getByText('All open tickets have an owner.')).toBeVisible();
  await button(main, 'Mine').click();
  await expect(queue.getByRole('listitem')).toHaveCount(1);
  await expect(target).toBeVisible();
  await button(main, 'All work').click();
  await page.reload();
  await expect(queue.getByRole('listitem')).toHaveCount(2);
  await expect(queue.getByText('Shift reviewer', { exact: true })).toBeVisible();
  await expect(button(queue, 'Claim')).toHaveCount(0);
  await search.fill('Shift reviewer');
  await expect(queue.getByRole('listitem')).toHaveCount(1);
  expect(await exportQueue()).toMatchObject({
    tickets: [
      {
        id: incident,
        owner_account_id: other,
        owner_inactive: false,
        owner_name: { untrusted: true, text: 'Shift reviewer' },
      },
    ],
  });
  const [saved] =
    await desk.app`select assignee_account_id=${other} as restored from cases where id=${incident}`;
  expect(saved?.restored).toBe(true);
  await page.goto(desk.origin + '/workspaces');
  await expect(main.getByText(/Finding owners.*Operator/)).toBeVisible();
  await expect(main.locator('dl div').filter({ hasText: 'Unassigned' }).locator('dd')).toHaveText(
    '0'
  );
  await team.close();
});

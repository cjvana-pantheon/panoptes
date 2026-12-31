import { readFile } from 'node:fs/promises';
import { invoke, processWorkflow, type Ctx } from '@panoptes/capabilities';
import type { Sql } from '@panoptes/db';
import type { Page } from '@playwright/test';
import { z } from 'zod';
import { test, expect } from './desk.js';

type Desk = { app: Sql; accountId: string };
const title = 'Style / headings';
const repo = 'demo/shop';
const workspace = 'apps/web';
const older = new Date(Date.now() - 45 * 86400000);

async function report(desk: Desk, count = 1, folder = workspace): Promise<void> {
  const ctx: Ctx = {
    db: desk.app,
    actor: { kind: 'account', id: desk.accountId, scopes: ['admin'] },
    now: () => older,
  };
  const issues = Array.from({ length: count }, (_, n) => ({
    path: 'src/feed.tsx',
    rule: 'headings',
    severity: 'high',
    line: n + 1,
  }));
  const request = {
    repository: repo,
    branch: 'main',
    workspace: folder,
    commit_sha: 'b'.repeat(40),
    report: JSON.stringify({ format: 'issues-v1', tool: 'Style', issues }),
  };
  const { digest } = z
    .object({ digest: z.string() })
    .parse(await invoke(ctx, 'intake.preview', request));
  await invoke(ctx, 'intake.apply', { ...request, digest });
}
const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true });
const click = async (page: Page, name: string) => button(page, name).click();
const input = (page: Page, name: string) => page.getByLabel(name, { exact: true });
async function fits(page: Page): Promise<void> {
  await expect
    .poll(() => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth))
    .toBeLessThanOrEqual(1);
}
async function openSingle(page: Page): Promise<void> {
  await click(page, 'All findings');
  await page.getByRole('link', { name: title, exact: true }).first().click();
  await expect(page.getByRole('heading', { name: title, exact: true })).toBeVisible();
}

test('repeat a group search after a new import with the keyboard', async ({ page, desk }) => {
  await report(desk);
  await page.goto(desk.origin + '/findings');
  const query = input(page, 'Title or rule');
  await query.fill('headings');
  await query.press('Enter');
  const groups = page.getByRole('list', { name: 'Active groups' });
  await expect(groups).toContainText('1 active');
  await report(desk, 2);
  await query.press('Enter');
  await expect(groups).toContainText('2 active');
  await expect(query).toBeFocused();
  await fits(page);
});

test('repeat an individual search without fetching hidden groups', async ({ page, desk }) => {
  await report(desk);
  const [importer] = await desk.owner`insert into accounts(role,email,display_name)
    values ('admin','reports@example.test','Report operator') returning id`;
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.goto(desk.origin + '/findings');
  const query = input(page, 'Title or rule');
  await query.fill('headings');
  await query.press('Enter');
  await expect(page.getByRole('list', { name: 'Active groups' })).toContainText('1 active');
  let hiddenGroupReads = 0;
  page.on('request', (request) => {
    if (request.url().endsWith('/capabilities/findings.groups')) hiddenGroupReads++;
  });
  await click(page, 'All findings');
  const titles = page.getByRole('link', { name: title, exact: true });
  await expect(titles).toHaveCount(1);
  await report({ app: desk.app, accountId: z.guid().parse(importer?.id) }, 21);
  await click(page, 'Search');
  await expect(titles).toHaveCount(20);
  await click(page, 'Next page');
  await expect(titles).toHaveCount(1);
  await query.press('Enter');
  await expect(titles).toHaveCount(20);
  await page.reload();
  await expect(query).toHaveValue('headings');
  await expect(titles).toHaveCount(20);
  expect(hiddenGroupReads).toBe(0);
  await fits(page);
});

test('queues, competing claims, paging, case and finding links and a filtered download', async ({
  page,
  desk,
}) => {
  await report(desk, 22);
  await desk.app`insert into cases(title,severity,written_by_kind,opened_at,updated_at,last_alert_at) values ('Sample case','info','system',now(),now(),now())`;
  await page.goto(desk.origin + '/work');
  await expect(page.getByText(/You have no open tickets/)).toBeVisible();
  await click(page, 'All work');
  await input(page, 'Ticket type').selectOption('finding');
  await input(page, 'Severity').selectOption('high');
  await input(page, 'Due').selectOption('overdue');
  const links = page.getByRole('link', { name: title, exact: true });
  await expect(links).toHaveCount(20);
  await click(page, 'Next page');
  await expect(links).toHaveCount(2);
  await click(page, 'Previous page');
  await expect(links).toHaveCount(20);
  await fits(page);
  const file = page.waitForEvent('download');
  await click(page, 'Export JSON');
  const download = await file;
  expect(download.suggestedFilename()).toBe('work-queue.json');
  const result = z
    .object({
      filters: z.object({
        queue: z.literal('all'),
        severity: z.literal('high'),
        kind: z.literal('finding'),
        due: z.literal('overdue'),
      }),
      tickets: z.array(z.object({ id: z.guid(), overdue: z.literal(true) })),
    })
    .parse(JSON.parse(await readFile(await download.path(), 'utf8')));
  expect(new Set(result.tickets.map((row) => row.id)).size).toBe(22);
  await input(page, 'Due').selectOption('week');
  await expect(page.getByText('No tickets match these filters.')).toBeVisible();
  await click(page, 'Reset filters');
  await input(page, 'Due').selectOption('none');
  await input(page, 'Ticket type').selectOption('case');
  await page.getByRole('link', { name: 'Sample case' }).click();
  await expect(page).toHaveURL(/\/cases\/[0-9a-f-]+$/);
  await page.goBack();
  await expect(input(page, 'Ticket type')).toHaveValue('case');
  await expect(input(page, 'Due')).toHaveValue('none');
  await click(page, 'Reset filters');
  await click(page, 'Unassigned');
  await expect(links).toHaveCount(20);
  const first = (await links.first().getAttribute('href'))?.split('/').at(-1);
  await desk.app`update findings set owner_account_id=${desk.accountId} where id=${z.guid().parse(first)}`;
  await button(page, 'Claim').first().click();
  await expect(page.getByRole('alert')).toContainText('changed');
  await click(page, 'Refresh');
  await expect(button(page, 'Claim').first()).toBeEnabled();
  await button(page, 'Claim').first().click();
  await expect(page.getByText(/Assigned to you. Open Mine/)).toBeVisible();
  await click(page, 'Mine');
  await expect(links).toHaveCount(2);
  await page.reload();
  await expect(links).toHaveCount(2);
  await links.first().click();
  await expect(page.getByRole('heading', { name: title })).toBeVisible();
});

test('workspace filter, grouped changes, collision recovery, details and saved comments', async ({
  page,
  desk,
}) => {
  await report(desk, 2);
  await page.goto(desk.origin + '/workspaces');
  await click(page, 'View findings');
  await expect(input(page, 'Repository')).toHaveValue(repo);
  await expect(page.getByRole('textbox', { name: 'Workspace', exact: true })).toHaveValue(
    workspace
  );
  const links = page.getByRole('link', { name: title, exact: true });
  await expect(links).toHaveCount(2);
  await report(desk, 1, 'apps/web-preview');
  await page.reload();
  await expect(links).toHaveCount(2);
  await input(page, 'Status').selectOption('fixed');
  await expect(page.getByText(/No findings match/)).toBeVisible();
  await click(page, 'Reset');
  await expect(links).toHaveCount(3);
  await page.getByRole('textbox', { name: 'Workspace', exact: true }).fill(workspace);
  await input(page, 'Repository').fill(repo);
  await input(page, 'Source').selectOption('scanner');
  await input(page, 'Severity').selectOption('high');
  await input(page, 'Overdue only').check();
  await input(page, 'Title or rule').fill('%');
  await click(page, 'Search');
  await expect(page.getByText(/No findings match/)).toBeVisible();
  await input(page, 'Title or rule').fill('HEADINGS');
  await input(page, 'Title or rule').press('Enter');
  await expect(links).toHaveCount(2);
  await click(page, 'Active groups');
  const group = page.getByRole('button', { name: /2 active/ });
  await group.click();
  await expect(links).toHaveCount(2);
  await click(page, 'Back to groups');
  await group.click();
  await desk.app`update findings set status='triaged' where evidence->>'workspace'=${workspace}`;
  await click(page, 'Apply to matching findings');
  await click(page, 'Refresh group');
  for (const action of ['assign', 'clear', 'comment', 'status']) {
    await group.click();
    await input(page, 'Group action').selectOption(action);
    if (action === 'status') {
      await input(page, 'Group status').selectOption('awaiting_promotion');
      await input(page, 'Reason').fill('Queued for the next release');
    }
    if (action === 'comment') {
      await input(page, 'Comment').fill('   ');
      await click(page, 'Apply to matching findings');
      await expect(page.getByText('Enter a note before saving.')).toBeVisible();
      await input(page, 'Comment').fill('Check this group');
    }
    await fits(page);
    await click(page, 'Apply to matching findings');
    await expect(page.getByText('Updated 2 matching findings.')).toBeVisible();
  }
  const [other] =
    await desk.app`select status,owner_account_id from findings where evidence->>'workspace'='apps/web-preview'`;
  expect(other).toMatchObject({ status: 'open', owner_account_id: null });
  await group.click();
  await links.first().click();
  await expect(page.getByText('Check this group')).toBeVisible();
  await page.getByText('Location', { exact: true }).click();
  await page.getByText('Evidence', { exact: true }).click();
  await expect(page.locator('.finding-report pre').getByText(/apps\/web\/src\/feed/)).toBeVisible();
  await click(page, 'Assign to me');
  await click(page, 'Clear owner');
  await input(page, 'Comment').fill(' ');
  await click(page, 'Add comment');
  await expect(page.getByText('Enter a comment.')).toBeVisible();
  await input(page, 'Comment').fill('<b>Plain note</b>');
  await click(page, 'Add comment');
  await expect(page.getByText('<b>Plain note</b>')).toBeVisible();
  await input(page, 'New status').selectOption('fixed');
  await input(page, 'Reason').fill('Verified the change');
  await click(page, 'Save status');
  await expect(page.getByText('fixed - Verified the change')).toBeVisible();
  await page.reload();
  await expect(page.getByText('<b>Plain note</b>')).toBeVisible();
  await fits(page);
  await page.getByRole('link', { name: 'Back to findings' }).click();
  await expect(page.getByRole('heading', { name: 'Findings', exact: true })).toBeVisible();
});

test('policy validation, stale revision, independent approval and read-only member views', async ({
  page,
  desk,
}) => {
  await report(desk);
  await page.goto(desk.origin + '/work');
  await click(page, 'Deadlines');
  await input(page, 'Critical days').fill('0');
  await click(page, 'Save policy');
  await expect(page.locator('input:invalid')).toHaveCount(1);
  const deadlines = [
    ['Critical', 2],
    ['High', 5],
    ['Medium', 10],
    ['Low', 15],
  ] as const;
  const toggle = input(page, 'Require a different administrator to approve a request');
  await expect(toggle).toBeDisabled();
  await expect(toggle).toHaveAccessibleDescription(/until a second administrator is active/);
  await desk.owner`insert into accounts(role,email,display_name) values('admin','second@example.test','Second')`;
  await page.reload();
  await click(page, 'Deadlines');
  for (const [level, days] of deadlines) await input(page, level + ' days').fill(String(days));
  await toggle.check();
  await desk.owner`update accounts set disabled_at=now() where email='second@example.test'`;
  await click(page, 'Save policy');
  await expect(page.getByRole('alert')).toContainText('not valid');
  await desk.owner`update accounts set disabled_at=null where email='second@example.test'`;
  await click(page, 'Save policy');
  await expect(page.getByText('Deadline policy saved.')).toBeVisible();
  // The confirmation precedes the readback. Make the other edit after it finishes.
  await expect(input(page, 'High days')).toBeEnabled();
  await expect(input(page, 'Medium days')).toHaveValue('10');
  await desk.app`update workflow_policy set revision=gen_random_uuid(),medium=12`;
  await input(page, 'High days').fill('6');
  await click(page, 'Save policy');
  await expect(page.getByRole('alert')).toContainText('changed');
  await click(page, 'Reload policy');
  await expect(input(page, 'Medium days')).toHaveValue('12');
  await expect(input(page, 'High days')).toHaveValue('5');
  await page.reload();
  await click(page, 'Deadlines');
  await expect(toggle).toBeChecked();
  await fits(page);
  await page.goto(desk.origin + '/findings');
  await openSingle(page);
  await input(page, 'New status').selectOption('request');
  await input(page, 'Business justification').fill('Pending review');
  await click(page, 'Request risk exception');
  await click(page, 'View in risk register');
  await expect(page.getByText(/different administrator must approve/)).toBeVisible();
  await expect(button(page, 'Approve')).toHaveCount(0);
  await click(page, 'Show all risk exceptions');
  await click(page, 'Decline');
  await click(page, 'Cancel');
  await click(page, 'Decline');
  await input(page, 'Decision note').fill('Return to the team');
  await click(page, 'Confirm decline');
  await expect(page.getByText('Exception declined.')).toBeVisible();
  await expect(page.getByText('Exception declined.')).toBeFocused();
  await input(page, 'State').selectOption('declined');
  await expect(page.getByText('Return to the team')).toBeVisible();
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.reload();
  await expect(page.getByRole('heading', { name: 'Your risk exceptions' })).toBeVisible();
  await expect(button(page, 'Workflow rules')).toHaveCount(0);
  await click(page, 'Deadlines');
  await expect(toggle).toBeDisabled();
  await expect(button(page, 'Save policy')).toHaveCount(0);
});

test('routing previews, form changes, worker receipts and retiring rules', async ({
  page,
  desk,
}) => {
  await report(desk);
  await page.goto(desk.origin + '/work');
  await click(page, 'Workflow rules');
  await expect(page.getByText(/No rules yet/)).toBeVisible();
  await click(page, 'New rule');
  await click(page, 'Cancel');
  await click(page, 'New rule');
  await input(page, 'Rule name').fill('Assign reviews');
  await click(page, 'Preview rule');
  await expect(page.getByText(/Choose at least one action/)).toBeVisible();
  await input(page, 'Request a timed exception').check();
  await input(page, 'Days requested').fill('10');
  await input(page, 'Reason').fill('Wait for the scheduled review');
  await click(page, 'Preview rule');
  await expect(page.getByText(/Exception requests need/)).toBeVisible();
  await input(page, 'Severity').selectOption('high');
  await input(page, 'Source').selectOption('scanner');
  await input(page, 'Asset type').selectOption('repo');
  await input(page, 'Repository').fill(repo);
  await input(page, 'Reported rule ID').fill('ci:headings');
  await input(page, 'Path prefix').fill('apps/web/');
  await input(page, 'Assign owner').selectOption(desk.accountId);
  await input(page, 'Deadline in days').fill('3');
  await input(page, 'Add label').fill('Editorial');
  await input(page, 'Notify inbox subscribers').check();
  await click(page, 'Preview rule');
  await expect(page.getByText('1 active match')).toBeVisible();
  expect(await desk.app`select id from workflow_rules`).toHaveLength(0);
  await input(page, 'Add label').fill('Typography');
  await expect(button(page, 'Activate rule')).toHaveCount(0);
  await click(page, 'Preview rule');
  await fits(page);
  await click(page, 'Activate rule');
  await expect(page.getByText(/Rule activated/)).toBeVisible();
  await processWorkflow(desk.app, new Date());
  await processWorkflow(desk.app, new Date());
  expect(await desk.app`select id from workflow_applications`).toHaveLength(1);
  await click(page, 'Refresh');
  await expect(page.getByText(/Applied 1 time/)).toBeVisible();
  await page.getByText('Conditions and actions', { exact: true }).click();
  await page.getByText('Outcome', { exact: true }).click();
  await expect(page.getByText('Inbox requested')).toBeVisible();
  await fits(page);
  await page.getByRole('link', { name: /^Finding / }).click();
  await expect(page.getByText('Typography', { exact: true })).toBeVisible();
  await click(page, 'View in risk register');
  await click(page, 'Approve');
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await click(page, 'Approve');
  await input(page, 'Decision note').fill(' ');
  await click(page, 'Confirm approval');
  await expect(page.getByText('Enter a decision note.')).toBeVisible();
  await input(page, 'Decision note').fill('Review after ten days');
  await click(page, 'Confirm approval');
  await expect(page.getByText('Exception approved.')).toBeVisible();
  await expect(page.getByText('Exception approved.')).toBeFocused();
  await page.reload();
  await input(page, 'State').selectOption('approved');
  await expect(page.getByText('Review after ten days')).toBeVisible();
  await processWorkflow(desk.app, new Date(Date.now() + 11 * 86400000));
  await click(page, 'Refresh');
  await expect(page.getByText('No matching risk exceptions.')).toBeVisible();
  await input(page, 'State').selectOption('expired');
  await expect(page.getByText('Review after ten days')).toBeVisible();
  await click(page, 'Workflow rules');
  await click(page, 'Retire');
  await click(page, 'Cancel');
  await click(page, 'Retire');
  await click(page, 'Confirm retirement');
  await expect(page.getByText(/Rule retired/)).toBeVisible();
  await page.reload();
  await expect(page.getByText(/No rules yet/)).toBeVisible();
  await expect(page.getByText('Inbox requested')).toBeVisible();
  await click(page, 'New rule');
  await input(page, 'Rule name').fill('Route alerts');
  await input(page, 'Record type').selectOption('alert');
  await input(page, 'Detection key').fill('manual');
  await input(page, 'Add label').fill('Team review');
  await click(page, 'Preview rule');
  await expect(page.getByText(/Choose a case action/)).toBeVisible();
  await input(page, 'Open a case if needed').check();
  await input(page, 'Start case review').check();
  await click(page, 'Preview rule');
  await expect(page.getByText('0 active matches')).toBeVisible();
  await click(page, 'Activate rule');
  await expect(page.getByText('Route alerts', { exact: true })).toBeVisible();
});

test('slow and failed reads recover and empty findings point to reports', async ({
  page,
  desk,
}) => {
  const list = '**/capabilities/workflow.tickets';
  const release = Promise.withResolvers<void>();
  await page.route(
    list,
    async (route) => {
      await release.promise;
      await route.abort();
    },
    { times: 1 }
  );
  await page.goto(desk.origin + '/work');
  await expect(page.getByText('Loading...').first()).toBeVisible();
  release.resolve();
  await expect(page.getByRole('alert')).toContainText('The request failed');
  await click(page, 'Retry');
  await expect(page.getByText(/You have no open tickets/)).toBeVisible();
  await click(page, 'All work');
  await expect(page.getByText('No open tickets.')).toBeVisible();
  await page.route('**/capabilities/findings.groups', (route) => route.abort(), { times: 1 });
  await page.goto(desk.origin + '/findings');
  await click(page, 'Retry');
  await expect(page.getByText('No matching reports yet.')).toBeVisible();
  await page.getByRole('link', { name: 'Open report intake' }).click();
  await expect(page).toHaveURL(/\/intake$/);
  await report(desk);
  await page.goto(desk.origin + '/findings');
  await page.route('**/capabilities/findings.get', (route) => route.abort(), { times: 1 });
  await click(page, 'All findings');
  await page.getByRole('link', { name: title }).click();
  await click(page, 'Retry');
  await expect(page.getByRole('heading', { name: title })).toBeVisible();
  await page.route('**/capabilities/findings.comment', (route) => route.abort(), { times: 1 });
  await input(page, 'Comment').fill('Do not lose my draft');
  await click(page, 'Add comment');
  await expect(page.getByRole('alert')).toContainText('The request failed');
  await expect(input(page, 'Comment')).toHaveValue('Do not lose my draft');
  await click(page, 'Add comment');
  await expect(page.getByText('Comment saved.')).toBeVisible();
});

test('inspect repeated titles across workspaces, find work by scope or owner, reload and export the filtered selection', async ({
  page,
  desk,
}) => {
  await report(desk, 2);
  await report(desk, 2, 'apps/mobile');
  await report(desk, 2);
  await page.goto(desk.origin + '/overview');
  await expect(
    page.getByRole('main').getByRole('link', { name: /^Style \/ headings/ })
  ).toHaveCount(4);
  await expect(
    page.getByRole('main').getByRole('link', { name: /^Style \/ headings.*apps\/mobile/ })
  ).toHaveCount(2);
  await page.goto(desk.origin + '/work');
  await click(page, 'All work');
  const list = page.getByRole('list', { name: 'Active tickets' });
  const links = list.getByRole('link', { name: title, exact: true });
  await expect(links).toHaveCount(4);
  const search = input(page, 'Search work');
  await search.fill('%');
  await expect(page.getByText('No tickets match these filters.')).toBeVisible();
  await search.fill('HEADING');
  await expect(links).toHaveCount(4);
  await search.fill(repo);
  await expect(list).toContainText('apps/web');
  await search.fill('apps/MOBILE');
  await expect(links).toHaveCount(2);
  await expect(list).not.toContainText('apps/web');
  await expect(list).toContainText('apps/mobile');
  await expect(page).toHaveURL(desk.origin + '/work');
  await page.reload();
  await expect(search).toHaveValue('apps/MOBILE');
  await expect(links).toHaveCount(2);
  const exportReady = page.waitForEvent('download');
  await click(page, 'Export JSON');
  const result = z
    .object({
      filters: z.object({ q: z.literal('apps/MOBILE') }),
      tickets: z
        .array(
          z.object({
            repository: z.object({ text: z.literal(repo), untrusted: z.literal(true) }),
            workspace: z.object({ text: z.literal('apps/mobile'), untrusted: z.literal(true) }),
          })
        )
        .length(2),
    })
    .parse(JSON.parse(await readFile(await (await exportReady).path(), 'utf8')));
  expect(result.tickets.length).toBe(2);
  await links.first().click();
  await expect(page.getByRole('heading', { name: title })).toBeVisible();
  await page.goBack();
  await expect(search).toHaveValue('apps/MOBILE');
  await expect(links).toHaveCount(2);
  await click(page, 'Reset filters');
  await expect(search).toHaveValue('');
  await expect(links).toHaveCount(4);
  await list.getByRole('button', { name: 'Claim' }).first().click();
  await expect(page.getByText(/Assigned to you/)).toBeVisible();
  await search.fill('Operator');
  await expect(links).toHaveCount(1);
  await fits(page);
});

test('label the applied finding page, keep search drafts separate and fit long counts in narrow queues', async ({
  page,
  desk,
}) => {
  await report(desk, 23);
  await page.goto(desk.origin + '/findings');
  const list = page.getByRole('list', { name: 'Active groups' });
  const group = list.getByRole('button', { name: /23 active/ });
  const count = page.locator('.finding-result');
  await expect(group).toContainText('23 overdue');
  await expect(count).toContainText('Showing 1-1 of 1 group (23 findings)');
  const query = input(page, 'Title or rule');
  const area = await query.boundingBox();
  if (!area) throw new Error('No search field.');
  await page.mouse.click(area.x + 30, area.y + 10);
  await expect(query).toBeFocused();
  await query.fill('not a match');
  await expect(page.getByText(/Choose Search to apply/)).toBeVisible();
  await expect(count).toContainText('Showing 1-1 of 1 group (23 findings)');
  await query.press('Enter');
  await expect(page.getByText(/No findings match/)).toBeVisible();
  await expect(count).toHaveCount(0);
  await click(page, 'Reset');
  await expect(group).toBeVisible();
  await input(page, 'Overdue only').check();
  await input(page, 'Severity').selectOption('high');
  await expect(group).toBeVisible();
  await page.setViewportSize({ width: 320, height: 760 });
  await fits(page);
  const badge = group.locator('.severity');
  await expect(badge).toHaveText('High');
  expect(await badge.evaluate((el) => el.getBoundingClientRect().width)).toBeLessThan(100);
  await click(page, 'All findings');
  await expect(count).toContainText('20 findings on this page');
  await click(page, 'Next page');
  await expect(count).toContainText('3 findings on this page');
  await page.reload();
  await expect(count).toContainText('3 findings on this page');
  await expect(input(page, 'Overdue only')).toBeChecked();
  await expect(input(page, 'Severity')).toHaveValue('high');
  await fits(page);
  await button(page, 'Active groups').press('Enter');
  await group.press('Enter');
  await expect(count).toContainText('20 findings on this page');
  await expect(page.getByText('Change 23 matching findings')).toBeVisible();
  await click(page, 'Back to groups');
  await expect(count).toContainText('Showing 1-1 of 1 group (23 findings)');
  await expect(group).toBeFocused();
});

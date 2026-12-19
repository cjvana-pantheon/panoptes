import { readFile } from 'node:fs/promises';
import { invoke, type Ctx } from '@panoptes/capabilities';
import type { Sql } from '@panoptes/db';
import type { Page } from '@playwright/test';
import { z } from 'zod';
import { test, expect } from './desk.js';

type Desk = { app: Sql; owner: Sql; accountId: string; origin: string };
const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true });
const click = async (page: Page, name: string) => button(page, name).click();
const field = (page: Page, name: string) => page.getByLabel(name, { exact: true });
const dialog = (page: Page) => page.getByRole('dialog', { name: 'Developer handoff' });
async function open(page: Page) {
  await button(page, 'Developer handoff').press('Enter');
  await expect(dialog(page)).toBeVisible();
}
async function fit(page: Page) {
  expect(
    await dialog(page).evaluate((node) => node.scrollWidth - node.clientWidth)
  ).toBeLessThanOrEqual(1);
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
  ).toBeLessThanOrEqual(1);
}
async function finding(desk: Desk, page: Page) {
  const ctx: Ctx = {
    actor: { kind: 'account', id: desk.accountId, scopes: ['admin'] },
    db: desk.app,
    now: () => new Date(),
  };
  const data = {
    repository: 'demo/example',
    workspace: 'apps/shop',
    branch: 'main',
    commit_sha: 'b'.repeat(40),
    report: JSON.stringify({
      format: 'issues-v1',
      tool: 'Internal QA',
      issues: [{ rule: 'missing-label', severity: 'high', line: 16, path: 'src/label.tsx' }],
    }),
  };
  const { digest } = z
    .object({ digest: z.string() })
    .parse(await invoke(ctx, 'intake.preview', data));
  await invoke(ctx, 'intake.apply', { ...data, digest });
  const [row] = await desk.app`select id from findings`;
  const id = z.guid().parse(row?.id);
  await invoke(ctx, 'findings.comment', { id, body: 'For local review only.' });
  await page.goto(desk.origin + '/findings/' + id);
  await expect(page.getByRole('heading', { name: 'Internal QA / missing-label' })).toBeVisible();
  return { ctx, id };
}

test('review and privately copy or save the exact issue, recover from a failed preview and return to work', async ({
  desk,
  page,
  context,
}) => {
  const { id } = await finding(desk, page);
  const release = Promise.withResolvers<void>();
  await page.route(
    '**/capabilities/sharing.preview',
    async (route) => {
      await release.promise;
      await route.abort();
    },
    { times: 1 }
  );
  await open(page);
  try {
    await expect(dialog(page).getByText('Loading handoff...')).toBeVisible();
  } finally {
    release.resolve();
  }
  await expect(dialog(page).getByRole('alert')).toContainText('The request failed');
  await click(page, 'Retry');
  await expect(button(page, 'Issue draft')).toHaveAttribute('aria-pressed', 'true');
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: desk.origin });
  for (const [name, format, extension] of [
    ['Markdown', 'markdown', 'md'],
    ['JSON', 'json', 'json'],
  ] as const) {
    await field(page, 'Issue format').selectOption(format);
    const preview = field(page, 'Issue preview');
    await expect(preview).toContainText('apps/shop/src/label.tsx');
    const body = await preview.innerText();
    expect(body).not.toMatch(/Internal QA|local review only|evidence|comment|report_id/);
    if (format === 'json') {
      expect(JSON.parse(body)).toMatchObject({
        line: 16,
        severity: 'high',
        status: 'open',
        rule: 'ci:missing-label',
        repository: 'demo/example',
      });
    } else expect(body).toContain('# Review high finding ');
    await click(page, 'Copy ' + name);
    await expect(dialog(page).getByText('Copied ' + name + '.')).toBeVisible();
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(body);
    const file = page.waitForEvent('download');
    await click(page, 'Save issue file');
    const saved = await file;
    expect(saved.suggestedFilename()).toBe('issue-' + id.slice(0, 8) + '.' + extension);
    expect(await readFile(await saved.path(), 'utf8')).toBe(body);
    await fit(page);
  }
  await click(page, 'History');
  await expect(dialog(page).getByText('No ticket changes yet.')).toBeVisible();
  await click(page, 'Issue draft');
  await page.keyboard.press('Escape');
  await expect(dialog(page)).toHaveCount(0);
  await page.getByRole('link', { name: 'Back to work' }).click();
  await expect(page.getByRole('heading', { name: 'My work' })).toBeVisible();
});

test('existing GitHub, Jira and Linear keys retain status and permanent local history', async ({
  desk,
  page,
}) => {
  await finding(desk, page);
  await open(page);
  await click(page, 'Tickets (0)');
  await expect(dialog(page).getByText('No linked tickets.')).toBeVisible();
  await click(page, 'Link existing ticket');
  await field(page, 'Ticket key').fill('//invalid/project/9');
  await click(page, 'Link ticket');
  await expect(dialog(page).getByRole('alert')).toContainText('Enter a ticket key');
  await click(page, 'Cancel');
  for (const [tracker, reference, canonical, state] of [
    ['github', 'Sample/Styles#9', 'sample/styles#9', 'in_progress'],
    ['jira', 'web-21', 'WEB-21', 'open'],
    ['linear', 'app-33', 'APP-33', 'blocked'],
  ] as const) {
    await click(page, 'Link existing ticket');
    await field(page, 'Tracker').selectOption(tracker);
    await field(page, 'Ticket key').fill(reference);
    await field(page, 'Ticket status').selectOption(state);
    await fit(page);
    await click(page, 'Link ticket');
    await expect(dialog(page).getByText(new RegExp(canonical))).toBeVisible();
  }
  await click(page, 'Link existing ticket');
  await field(page, 'Ticket key').fill('sample/styles#9');
  await click(page, 'Link ticket');
  await expect(dialog(page).getByRole('alert')).toContainText('already linked');
  await click(page, 'Cancel');
  await fit(page);
  const jira = dialog(page).getByRole('listitem').filter({ hasText: 'WEB-21' });
  await jira.getByRole('button', { name: 'Edit status' }).click();
  await expect(button(page, 'Save ticket status')).toBeDisabled();
  await click(page, 'Cancel');
  await jira.getByRole('button', { name: 'Edit status' }).click();
  await field(page, 'Ticket status').selectOption('done');
  await click(page, 'Save ticket status');
  await expect(jira).toContainText('Done');
  const github = dialog(page).getByRole('listitem').filter({ hasText: 'sample/styles#9' });
  await github.getByRole('button', { name: 'Remove link' }).click();
  await click(page, 'Cancel');
  await github.getByRole('button', { name: 'Remove link' }).click();
  await click(page, 'Confirm removal');
  await expect(dialog(page).getByText(/Link removed/)).toBeVisible();
  await click(page, 'Close');
  await page.reload();
  await open(page);
  await click(page, 'Tickets (2)');
  await expect(github).toHaveCount(0);
  await expect(jira).toContainText('Done');
  await click(page, 'History');
  await expect(dialog(page).getByRole('listitem')).toHaveCount(5);
  await expect(dialog(page).getByText(/Removed by Operator/)).toBeVisible();
  await expect(dialog(page).getByText(/Updated by Operator/)).toBeVisible();
  await fit(page);
  expect(await desk.app`select status from findings`).toEqual([{ status: 'open' }]);
});

test('stale and former operators cannot prepare a changed draft or write a reference', async ({
  page,
  desk,
}) => {
  const { id } = await finding(desk, page);
  const downloads: string[] = [];
  page.on('download', (file) => downloads.push(file.suggestedFilename()));
  await open(page);
  await expect(field(page, 'Issue preview')).toContainText('high finding');
  await desk.app`update findings set severity='low' where id=${id}`;
  await click(page, 'Save issue file');
  await expect(dialog(page).getByRole('alert')).toContainText('changed');
  await expect(field(page, 'Issue preview')).toHaveCount(0);
  expect(downloads).toHaveLength(0);
  await click(page, 'Refresh handoff');
  await expect(field(page, 'Issue preview')).toContainText('low finding');
  await click(page, 'Close');
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await desk.app`update findings set owner_account_id=${desk.accountId} where id=${id}`;
  await page.reload();
  await open(page);
  await expect(button(page, 'Issue draft')).toBeVisible();
  await click(page, 'Tickets (0)');
  await click(page, 'Link existing ticket');
  await field(page, 'Ticket key').fill('owner/project#3');
  await desk.app`update findings set owner_account_id=null where id=${id}`;
  await click(page, 'Link ticket');
  await expect(dialog(page).getByRole('alert')).toContainText('Your access changed');
  await click(page, 'Refresh handoff');
  await expect(dialog(page).getByText(/Only the current assignee/)).toBeVisible();
  await expect(button(page, 'Link existing ticket')).toHaveCount(0);
  await expect(button(page, 'Issue draft')).toHaveCount(0);
  await click(page, 'History');
  await expect(dialog(page).getByText('No ticket changes yet.')).toBeVisible();
  expect(await desk.app`select id from sharing_events`).toHaveLength(0);
});

test('clipboard unavailable fallback and ticket history pagination', async ({ page, desk }) => {
  // Exercise the browser fallback when the optional clipboard API is absent.
  await page.addInitScript(() =>
    Object.defineProperty(navigator, 'clipboard', { value: undefined })
  );
  const { ctx, id } = await finding(desk, page);
  const ref = { finding_id: id };
  const current = async () =>
    z.object({ revision: z.string() }).parse(await invoke(ctx, 'sharing.preview', ref));
  const { link_id } = z.object({ link_id: z.guid() }).parse(
    await invoke(ctx, 'sharing.record', {
      ...ref,
      ...(await current()),
      change: { action: 'linked', provider: 'linear', reference: 'ID-42', state: 'open' },
    })
  );
  for (let n = 0; n < 20; n++) {
    await invoke(ctx, 'sharing.record', {
      ...ref,
      ...(await current()),
      change: { action: 'updated', link_id, state: n % 2 ? 'open' : 'blocked' },
    });
  }
  await open(page);
  await click(page, 'Copy Markdown');
  await expect(dialog(page).getByRole('alert')).toContainText('Clipboard access is unavailable');
  const file = page.waitForEvent('download');
  await click(page, 'Save issue file');
  expect((await file).suggestedFilename()).toMatch(/[.]md$/);
  await page.route('**/capabilities/sharing.history', (route) => route.abort(), { times: 1 });
  await click(page, 'History');
  await click(page, 'Retry');
  const entries = dialog(page).getByRole('listitem');
  await expect(entries).toHaveCount(20);
  await click(page, 'Next page');
  await expect(entries).toHaveCount(1);
  await expect(entries.first()).toContainText('Linked by Operator');
  await click(page, 'Previous page');
  await expect(entries).toHaveCount(20);
  await fit(page);
});

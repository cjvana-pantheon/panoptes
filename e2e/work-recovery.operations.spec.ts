import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { invoke, processPlaybooks, processWorkflow, type Ctx } from '@panoptes/capabilities';
import type { Sql } from '@panoptes/db';
import type { Locator, Page } from '@playwright/test';
import { z } from 'zod';
import { test, expect } from './desk.js';

const button = (root: Page | Locator, name: string) =>
  root.getByRole('button', { name, exact: true });
const field = (page: Page, name: string) => page.getByLabel(name, { exact: true });
const list = (page: Page, name: string) => page.getByRole('list', { name, exact: true });
const endpoint = (name: string) => '**/api/v1/capabilities/' + name;
const fail = (page: Page, name: string) =>
  page.route(endpoint(name), (route) => route.abort(), { times: 1 });

async function pause(page: Page, name: string, outcome: 'continue' | 'abort' = 'continue') {
  const pending = Promise.withResolvers<void>();
  await page.route(
    endpoint(name),
    async (route) => {
      await pending.promise;
      if (outcome === 'abort') await route.abort();
      else await route.continue();
    },
    { times: 1 }
  );
  return pending.resolve;
}

function context(db: Sql, id: string, at = new Date()): Ctx {
  return { db, actor: { kind: 'account', id, scopes: ['admin'] }, now: () => at };
}

// Give all rows the same time to exercise cursor tie-breaking on the next page.
async function findings(db: Sql, count = 1, separateRules = false) {
  const [row] = await db`with repo as (
    insert into assets (kind,key,name) values ('repo','repo:sample/site','sample/site') returning id
  ) insert into findings(asset_id,source,fingerprint,rule_id,title,severity,first_seen_at,last_seen_at)
    select id,'scanner',md5('sample-' || n),
      case when ${separateRules} then 'layout-' || n else 'layout' end,
      'Layout ' || n,'high',now() - interval '10 days',now()
    from repo cross join generate_series(1,${count}::int) n returning id`;
  return z.guid().parse(row?.id);
}

async function forward(page: Page, rows: Locator, count: number) {
  await expect(rows).toHaveCount(20);
  await button(page, 'Next page').press('Enter');
  await expect(rows).toHaveCount(count);
  await expect(rows.first()).toBeFocused();
  await expect(button(page, 'Next page')).toBeDisabled();
}

async function previous(page: Page, rows: Locator) {
  await button(page, 'Previous page').press('Enter');
  await expect(rows).toHaveCount(20);
  await expect(rows.first()).toBeFocused();
  await expect(button(page, 'Previous page')).toBeDisabled();
}

test('move between sections by keyboard, apply the deadline policy and claim a case', async ({
  page,
  desk,
}) => {
  await findings(desk.app, 3);
  await desk.app`update findings set status='fixed',resolved_at=now() where title='Layout 2'`;
  await desk.app`insert into workflow_ticket_meta(kind,id,due_days)
    select 'finding',id,60 from findings where title='Layout 3'`;
  await desk.app`insert into cases(title,severity,written_by_kind,opened_at,updated_at,last_alert_at)
    select title,severity,'system',now()-interval '10 days',now(),now()
    from (values ('Style review','high'),('Later review','info')) f(title,severity)`;
  await page.goto(desk.origin + '/work');
  const queue = button(page, 'Queue');
  const deadlines = button(page, 'Deadlines');
  await queue.press('ArrowLeft');
  await expect(deadlines).toBeFocused();
  await page.keyboard.press('ArrowRight');
  await expect(queue).toBeFocused();
  await page.keyboard.press('End');
  await expect(deadlines).toBeFocused();
  await expect(queue).toHaveAttribute('aria-pressed', 'true');
  await page.keyboard.press('Home');
  await expect(queue).toBeFocused();
  await page.keyboard.press('ArrowRight');
  await expect(button(page, 'Risk exceptions')).toBeFocused();
  await page.keyboard.press('Space');
  await expect(page.getByRole('heading', { name: 'Risk exception register' })).toBeVisible();
  await fail(page, 'workflow.due_get');
  await button(page, 'Risk exceptions').press('End');
  await page.keyboard.press('Enter');
  await button(page, 'Retry').click();
  await field(page, 'High days').fill('5');
  await button(page, 'Save policy').click();
  await expect(page.getByText('Deadline policy saved.')).toBeVisible();
  await queue.press('Enter');
  await button(page, 'Unassigned').click();
  const tickets = list(page, 'Active tickets');
  await expect(tickets.getByRole('link')).toHaveCount(4);
  await expect(tickets.getByText('Overdue since')).toHaveCount(2);
  await expect(tickets.getByText('No deadline')).toHaveCount(1);
  await expect(tickets.getByText('Due', { exact: true })).toHaveCount(1);
  expect(
    await desk.app`select title,extract(day from (target_at-opened_at))::int as days
    from workflow_tickets where kind='finding' order by title`
  ).toEqual([
    { title: 'Layout 1', days: 5 },
    { title: 'Layout 2', days: 30 },
    { title: 'Layout 3', days: 60 },
  ]);
  await field(page, 'Ticket type').selectOption('case');
  const query = field(page, 'Search work');
  await query.fill('Style');
  await expect(tickets.getByRole('link')).toHaveCount(1);
  await query.press('Escape');
  await expect(query).toHaveValue('');
  await expect(tickets.getByRole('link')).toHaveCount(2);
  const target = tickets.getByRole('listitem').filter({ hasText: 'Style review' });
  await button(target, 'Claim').click();
  await expect(page.getByText(/Assigned to you/)).toBeVisible();
  await expect(target).toHaveCount(0);
  await button(page, 'Mine').click();
  await page.reload();
  await expect(target).toContainText('Operator');
  await expect(button(tickets, 'Claim')).toHaveCount(0);
  expect(await desk.app`select assignee_account_id from cases where title='Style review'`).toEqual([
    { assignee_account_id: desk.accountId },
  ]);
});

test('keep the later queue page when a claim completes after opening a finding', async ({
  page,
  desk,
}) => {
  await findings(desk.app, 23);
  await page.goto(desk.origin + '/work');
  await button(page, 'All work').click();
  await field(page, 'Ticket type').selectOption('finding');
  const tickets = list(page, 'Active tickets');
  const titles = tickets.getByRole('link');
  await forward(page, titles, 3);
  const href = z.string().parse(await titles.first().getAttribute('href'));
  const release = await pause(page, 'workflow.claim');
  const claimed = page.waitForResponse(endpoint('workflow.claim'));
  try {
    await button(tickets, 'Claim').first().click();
    await expect(button(page, 'Claiming...')).toBeVisible();
    await expect(field(page, 'Search work')).toBeDisabled();
    await titles.first().click();
    await expect(button(page, 'Assign to me')).toBeVisible();
  } finally {
    release();
  }
  expect((await claimed).ok()).toBe(true);
  await expect(page).toHaveURL(desk.origin + href);
  await page.getByRole('link', { name: 'Back to work' }).click();
  await expect(titles).toHaveCount(3);
  await expect(tickets.getByRole('listitem').first()).toContainText('Operator');
  await page.reload();
  await expect(titles.first()).toHaveAttribute('href', href);
  await expect(field(page, 'Ticket type')).toHaveValue('finding');
  await previous(page, titles);
});

async function interruptDownload(page: Page, action: () => Promise<void>, laterPage = false) {
  const pause = Promise.withResolvers<void>();
  const marker = laterPage ? '"cursor"' : '"prepare_export"';
  await page.route(
    endpoint('workflow.tickets'),
    async (route) => {
      if (route.request().postData()?.includes(marker)) await pause.promise;
      await route.continue();
    },
    { times: laterPage ? 2 : 1 }
  );
  const sent = page.waitForRequest(
    (request) =>
      request.url().endsWith('/workflow.tickets') && request.postData()?.includes(marker) === true
  );
  try {
    await button(page, 'Export JSON').click();
    await sent;
    const trigger = button(page, 'Export JSON');
    await expect(trigger).toBeDisabled();
    await expect(trigger).toHaveAttribute('aria-busy', 'true');
    await expect(button(page, 'Cancel export')).toBeEnabled();
    await action();
  } finally {
    pause.resolve();
  }
  const request = await sent;
  expect(await request.response()).toBeNull();
  expect(request.failure()).toBeTruthy();
}

test('avoid incomplete exports after a failed page, a large selection or a change of view', async ({
  page,
  desk,
}) => {
  await desk.app`insert into cases(title,severity,written_by_kind,opened_at,updated_at,last_alert_at)
    select 'Review ' || n,case when n=1 then 'high' when n<=202 then 'medium' else 'low' end,'system',now(),now(),now()
    from generate_series(1,10001) n`;
  await desk.app`update cases set evidence='[{"fixture":"SAMPLE_PRIVATE_EVIDENCE"}]'::jsonb where severity='high'`;
  await desk.app`insert into case_notes(case_id,body,author_kind)
    select id,'SAMPLE_PRIVATE_NOTE','system' from cases where severity='high'`;
  await page.goto(desk.origin + '/work');
  const save = button(page, 'Export JSON');
  await expect(page.getByText(/You have no open tickets/)).toBeVisible();
  await expect(save).toBeDisabled();
  await button(page, 'All work').click();
  await field(page, 'Severity').selectOption('medium');
  await expect(save).toBeEnabled();
  const files: string[] = [];
  page.on('download', (file) => files.push(file.suggestedFilename()));
  const tickets = endpoint('workflow.tickets');
  await page.route(
    tickets,
    (route) =>
      route.request().postData()?.includes('"cursor"') ? route.abort() : route.continue(),
    { times: 2 }
  );
  await save.click();
  await expect(page.getByRole('alert')).toContainText('The request failed');
  await button(page, 'Reset filters').click();
  await expect(save).toBeEnabled();
  await expect(page.getByRole('alert')).toHaveCount(0);
  const requested: unknown[] = [];
  page.on('request', (req) => {
    if (req.url().endsWith('/workflow.tickets')) requested.push(req.postDataJSON());
  });
  const viewport = page.viewportSize();
  const reset = button(page, 'Reset filters');
  // At a narrow tablet width the warning wraps beside the buttons.
  if (viewport?.width === 820) await page.setViewportSize({ ...viewport, width: 680 });
  await page.evaluate(() => document.fonts.ready.then(() => undefined));
  const excess = page.waitForResponse(tickets);
  // On a phone the buttons start below the fold. Scroll first, so only a layout shift moves them.
  await save.scrollIntoViewIfNeeded();
  const resetAt = await reset.boundingBox();
  const original = await save.boundingBox();
  await save.press('Enter');
  await expect(page.getByRole('alert')).toContainText('More than 10,000 tickets match');
  expect(await save.boundingBox()).toEqual(original);
  expect(await reset.boundingBox()).toEqual(resetAt);
  if (viewport?.width === 820) await page.setViewportSize(viewport);
  expect(requested).toEqual([{ queue: 'all', limit: 200, prepare_export: true }]);
  expect(await (await excess).json()).toEqual({
    result: { export_size: 'over_limit', items: [], next_cursor: null },
  });
  expect(files).toEqual([]);
  await field(page, 'Severity').selectOption('high');
  await expect(list(page, 'Active tickets').getByRole('link')).toHaveCount(1);
  const downloaded = page.waitForEvent('download');
  await save.click();
  const file = await downloaded;
  const json = z.object({
    filters: z.strictObject({ queue: z.literal('all'), severity: z.literal('high') }),
    tickets: z.array(z.object({ title: z.object({ text: z.string() }), comments: z.int() })),
  });
  const raw = await readFile(await file.path(), 'utf8');
  expect(raw).not.toMatch(
    /SAMPLE_PRIVATE_NOTE|SAMPLE_PRIVATE_EVIDENCE|"(prepare_export|export_size|next_cursor|cursor)"/
  );
  const saved = json.parse(JSON.parse(raw));
  expect(saved.tickets).toEqual([{ title: { text: 'Review 1' }, comments: 1 }]);
  await field(page, 'Severity').selectOption('medium');
  await expect(save).toBeEnabled();
  await interruptDownload(
    page,
    async () => {
      await button(page, 'Risk exceptions').click();
      await expect(page.getByRole('heading', { name: 'Risk exception register' })).toBeVisible();
    },
    true
  );
  await expect(page.getByText('No matching risk exceptions.')).toBeVisible();
  expect(files).toEqual(['work-queue.json']);
});

test('save exactly 10,000 unique tickets across 50 pages with one size check', async ({
  page,
  desk,
}) => {
  await desk.app`insert into cases(title,severity,written_by_kind)
    select 'Entry '||n,'low','system' from generate_series(1,10000) n`;
  await page.goto(desk.origin + '/work');
  await button(page, 'All work').click();
  const save = button(page, 'Export JSON');
  await expect(save).toBeEnabled();
  const requested: unknown[] = [];
  page.on('request', (req) => {
    if (req.url().endsWith('/workflow.tickets')) requested.push(req.postDataJSON());
  });
  const downloaded = page.waitForEvent('download');
  await save.click();
  const file = await downloaded;
  expect(requested[0]).toEqual({ queue: 'all', limit: 200, prepare_export: true });
  const next = z.strictObject({
    queue: z.literal('all'),
    limit: z.literal(200),
    cursor: z.string().min(1),
  });
  expect(z.array(next).parse(requested.slice(1))).toHaveLength(49);
  const saved = z
    .strictObject({
      filters: z.strictObject({ queue: z.literal('all') }),
      tickets: z.array(z.object({ id: z.guid() })).length(10000),
    })
    .parse(JSON.parse(await readFile(await file.path(), 'utf8')));
  expect(new Set(saved.tickets.map((item) => item.id)).size).toBe(10000);
  await expect(page.getByText('Exported 10,000 tickets.')).toBeVisible();
});

test('cancel a queue export before and after the count, then retry from the keyboard', async ({
  page,
  desk,
}) => {
  await desk.app`insert into cases(title,severity,written_by_kind)
    select 'Entry '||n,'medium','system' from generate_series(1,201) n`;
  await page.goto(desk.origin + '/work');
  await button(page, 'All work').click();
  const severity = field(page, 'Severity');
  await severity.selectOption('medium');
  const save = button(page, 'Export JSON');
  const cancel = button(page, 'Cancel export');
  const progress = page.getByRole('progressbar', { name: 'Tickets loaded' });
  await expect(save).toBeEnabled();
  await page.evaluate(() => document.fonts.ready.then(() => undefined));
  await save.scrollIntoViewIfNeeded();
  const original = await save.boundingBox();
  const requests: unknown[] = [];
  const files: string[] = [];
  page.on('request', (req) => {
    if (req.url().endsWith('/workflow.tickets')) requests.push(req.postDataJSON());
  });
  page.on('download', (file) => files.push(file.suggestedFilename()));
  for (const later of [false, true]) {
    requests.length = 0;
    await interruptDownload(
      page,
      async () => {
        await expect(progress).toHaveAttribute(
          'aria-valuetext',
          later ? '200 of 201 tickets' : 'Counting tickets...'
        );
        if (later) {
          await expect(progress).toHaveAttribute('value', '200');
          await expect(progress).toHaveAttribute('max', '201');
        }
        expect(await save.boundingBox()).toEqual(original);
        await save.press('Enter');
        await save.press('Tab');
        await expect(cancel).toBeFocused();
        await cancel.press('Enter');
      },
      later
    );
    await expect(page.getByText('Export canceled. No file saved.')).toBeVisible();
    await expect(save).toBeEnabled();
    await expect(save).toBeFocused();
    await expect(cancel).toHaveCount(0);
    await expect(progress).toHaveCount(0);
    await expect(severity).toHaveValue('medium');
    expect(await save.boundingBox()).toEqual(original);
    expect(requests).toHaveLength(later ? 2 : 1);
    expect(files).toEqual([]);
  }
  requests.length = 0;
  await save.press('Enter');
  await expect(page.getByText('Exported 201 tickets.')).toBeVisible();
  await expect.poll(() => files).toEqual(['work-queue.json']);
  expect(requests).toHaveLength(2);
  expect(requests[0]).toEqual({
    queue: 'all',
    severity: 'medium',
    limit: 200,
    prepare_export: true,
  });
  expect(await save.boundingBox()).toEqual(original);
});

test('return focus only when the completed export removes a focused Cancel button', async ({
  page,
  desk,
}) => {
  await desk.app`insert into cases(title,severity,written_by_kind) values ('Review handoff','low','system')`;
  await page.goto(desk.origin + '/work');
  await button(page, 'All work').click();
  const save = button(page, 'Export JSON');
  const cancel = button(page, 'Cancel export');
  const search = field(page, 'Search work');
  await expect(save).toBeEnabled();
  for (const scenario of ['complete', 'fail', 'moved']) {
    const resume = await pause(
      page,
      'workflow.tickets',
      scenario === 'fail' ? 'abort' : 'continue'
    );
    try {
      await save.press('Enter');
      await expect(cancel).toBeEnabled();
      await save.press('Tab');
      await expect(cancel).toBeFocused();
      if (scenario === 'moved') await search.focus();
    } finally {
      resume();
    }
    if (scenario === 'fail')
      await expect(page.getByRole('alert')).toContainText('The request failed');
    else await expect(page.getByText('Exported 1 ticket.')).toBeVisible();
    await expect(cancel).toHaveCount(0);
    await expect(scenario === 'moved' ? search : save).toBeFocused();
  }
});

test('stop a changing export and retry from the first page without duplicate tickets', async ({
  page,
  desk,
}) => {
  await desk.app`insert into cases(title,severity,written_by_kind)
    select 'Task '||n,case when n=201 then 'medium' else 'high' end,'system'
    from generate_series(1,201) n`;
  await page.goto(desk.origin + '/work');
  await button(page, 'All work').click();
  const save = button(page, 'Export JSON');
  await expect(save).toBeEnabled();
  const files: string[] = [];
  page.on('download', (file) => files.push(file.suggestedFilename()));
  const tickets = endpoint('workflow.tickets');
  const interrupted = async (change: () => Promise<void>) => {
    let changed = false;
    await page.route(
      tickets,
      async (route) => {
        if (route.request().postData()?.includes('"cursor"')) {
          await change();
          changed = true;
        }
        await route.continue();
      },
      { times: 2 }
    );
    await save.click();
    await expect(save).toBeEnabled();
    await expect(page.getByRole('alert')).toContainText('The queue changed during export');
    expect(changed).toBe(true);
    expect(files).toEqual([]);
  };
  await interrupted(async () => {
    await desk.app`insert into cases(title,severity,written_by_kind) values('Late','low','system')`;
  });
  await interrupted(async () => {
    await desk.app`update cases set status='closed',closed_at=now() where title='Late'`;
  });
  await interrupted(async () => {
    // Move an earlier row past the cursor and remove the last one, keeping the page length.
    await desk.app`update cases set severity='low' where title='Task 1'`;
    await desk.app`update cases set status='closed',closed_at=now() where title='Task 201'`;
  });
  await desk.app`insert into cases(title,severity,written_by_kind) values('Last','low','system')`;
  await button(page, 'Refresh').click();
  await expect(save).toBeEnabled();
  await expect(page.getByRole('alert')).toHaveCount(0);
  const downloaded = page.waitForEvent('download');
  await save.press('Enter');
  const file = await downloaded;
  const saved = z
    .strictObject({
      filters: z.strictObject({ queue: z.literal('all') }),
      tickets: z.array(z.object({ id: z.guid() })).length(201),
    })
    .parse(JSON.parse(await readFile(await file.path(), 'utf8')));
  expect(new Set(saved.tickets.map((item) => item.id)).size).toBe(201);
  await expect(page.getByRole('alert')).toHaveCount(0);
  expect(files).toEqual(['work-queue.json']);
});

test('recover a failed first page and abandon a download as soon as the search changes', async ({
  page,
  desk,
}) => {
  await desk.app`insert into cases(title,severity,written_by_kind) values('Record','high','system')`;
  await page.goto(desk.origin + '/work');
  await button(page, 'All work').click();
  const save = button(page, 'Export JSON');
  await expect(save).toBeEnabled();
  const files: string[] = [];
  page.on('download', (file) => files.push(file.suggestedFilename()));
  await fail(page, 'workflow.tickets');
  await save.click();
  await expect(page.getByRole('alert')).toContainText('The request failed');
  const search = field(page, 'Search work');
  await interruptDownload(page, () => search.fill('Missing'));
  await expect(page.getByText('No tickets match these filters.')).toBeVisible();
  await expect(save).toBeDisabled();
  await page.reload();
  await expect(search).toHaveValue('Missing');
  await expect(page.getByRole('alert')).toHaveCount(0);
  await button(page, 'Reset filters').press('Enter');
  await expect(search).toBeFocused();
  await expect(save).toBeEnabled();
  expect(files).toEqual([]);
  const done = page.waitForEvent('download');
  await save.click();
  await done;
  await expect(page.getByText('Exported 1 ticket.')).toBeVisible();
  expect(files).toEqual(['work-queue.json']);
});

test('discard the old queue download on refresh and claim', async ({ page, desk }) => {
  await desk.app`insert into cases(title,severity,written_by_kind) values('Unowned','low','system')`;
  await page.goto(desk.origin + '/work');
  await button(page, 'Unassigned').click();
  const files: string[] = [];
  page.on('download', (file) => files.push(file.suggestedFilename()));
  const save = button(page, 'Export JSON');
  for (const action of ['Refresh', 'Claim']) {
    await expect(save).toBeEnabled();
    await interruptDownload(page, async () => {
      await button(page, action).click();
      await expect(save).toBeVisible();
    });
  }
  await expect(page.getByText('All open tickets have an owner.')).toBeVisible();
  await expect(save).toBeDisabled();
  expect(files).toEqual([]);
});

test('recover repository choices and individual results, page both finding views and restore focus', async ({
  page,
  desk,
}) => {
  await findings(desk.app, 23, true);
  await fail(page, 'assets.list');
  await page.goto(desk.origin + '/findings');
  await expect(page.getByText(/Suggestions unavailable/)).toBeVisible();
  const repo = field(page, 'Repository');
  await repo.fill('sample/site');
  const groups = list(page, 'Active groups').getByRole('button');
  await forward(page, groups, 3);
  const key = z.string().parse(await groups.first().getAttribute('value'));
  await page.reload();
  await expect(groups.first()).toHaveAttribute('value', key);
  await expect(repo).toHaveValue('sample/site');
  await groups.first().press('Enter');
  await button(page, 'Back to groups').press('Enter');
  await expect(groups.first()).toBeFocused();
  await previous(page, groups);
  await repo.clear();
  // The native suggestion popup is outside the page in headless Chromium.
  // Check the choices attached to this field and use the offered repository.
  const choices = () =>
    repo.evaluate((input: HTMLInputElement) =>
      Array.from(input.list?.options ?? [], (option) => option.value)
    );
  await expect.poll(choices).toEqual(['sample/site']);
  await repo.fill(z.string().parse((await choices())[0]));
  await fail(page, 'findings.search');
  await button(page, 'All findings').click();
  await button(page, 'Retry').click();
  const titles = list(page, 'Findings').getByRole('link');
  await forward(page, titles, 3);
  const href = z.string().parse(await titles.first().getAttribute('href'));
  await titles.first().press('Enter');
  await expect(page).toHaveURL(desk.origin + href);
  await page.getByRole('link', { name: 'Back to findings' }).click();
  await expect(titles.first()).toHaveAttribute('href', href);
  await page.reload();
  await expect(titles.first()).toHaveAttribute('href', href);
  await previous(page, titles);
  const query = field(page, 'Title or rule');
  await query.fill('unreported');
  await query.press('Enter');
  await expect(page.getByText(/No findings match/)).toBeVisible();
  await query.press('Escape');
  await expect(query).toHaveValue('');
  await expect(page.getByText(/Results still use/)).toBeVisible();
  await page.getByRole('link', { name: 'Open report intake' }).click();
  await expect(page).toHaveURL(desk.origin + '/intake');
  await page.goBack();
  await expect(query).toHaveValue('unreported');
  await query.press('Escape');
  await button(page, 'Search').click();
  await expect(titles).toHaveCount(20);
});

test('limit bulk changes to reviewed pages, preserve failed notes and handle an emptied group', async ({
  page,
  desk,
}) => {
  await findings(desk.app, 501);
  await desk.app`update findings set severity='medium' where title='Layout 501'`;
  await page.goto(desk.origin + '/findings');
  const group = list(page, 'Active groups').getByRole('button');
  const submit = button(page, 'Apply to matching findings');
  await expect(group).toContainText('501 active');
  await group.click();
  await expect(page.getByText(/Narrow the filters to 500/)).toBeVisible();
  await expect(submit).toHaveCount(0);
  await field(page, 'Severity').selectOption('high');
  await expect(group).toContainText('500 active');
  await fail(page, 'findings.search');
  await group.click();
  await expect(page.getByRole('alert')).toContainText('The request failed');
  await expect(submit).toBeDisabled();
  await button(page, 'Retry').click();
  await expect(submit).toBeEnabled();
  const query = field(page, 'Title or rule');
  await query.fill('Layout 1');
  await expect(submit).toBeDisabled();
  await expect(page.getByText(/restore the previous text/)).toBeVisible();
  await query.clear();
  await expect(submit).toBeEnabled();
  await submit.click();
  await expect(page.getByText('Updated 500 matching findings.')).toBeVisible();
  expect(
    await desk.app`select count(*)::int as owned from findings where owner_account_id=${desk.accountId}`
  ).toEqual([{ owned: 500 }]);
  await query.fill('Layout 10');
  await query.press('Enter');
  await expect(group).toContainText('11 active');
  await query.fill('Layout 2');
  await query.press('Enter');
  await expect(group).toContainText('111 active');
  await group.click();
  const rows = list(page, 'Findings').getByRole('link');
  await button(page, 'Next page').press('Enter');
  await expect(rows.first()).toBeFocused();
  await expect(button(page, 'Previous page')).toBeEnabled();
  await previous(page, rows);
  await field(page, 'Group action').selectOption('comment');
  const comment = field(page, 'Comment');
  await comment.fill('Review the full group');
  await fail(page, 'findings.group_action');
  await submit.click();
  await expect(page.getByRole('alert')).toContainText('The request failed');
  await expect(comment).toHaveValue('Review the full group');
  await submit.click();
  await expect(page.getByText('Updated 111 matching findings.')).toBeFocused();
  expect(
    await desk.app`select count(distinct f.id)::int as members,count(*)::int as notes,
      bool_and(f.title like 'Layout 2%') as scoped
    from finding_comments c join findings f on c.finding_id=f.id
    where c.body='Review the full group'`
  ).toEqual([{ members: 111, notes: 111, scoped: true }]);
  await expect(group).toContainText('111 active');
  await desk.app`update findings set status='fixed',resolved_at=now() where title like 'Layout 2%'`;
  await group.click();
  await expect(button(page, 'Refresh group')).toBeVisible();
  await expect(submit).toBeDisabled();
  await page.getByRole('link', { name: 'Open report intake' }).click();
  await expect(page).toHaveURL(desk.origin + '/intake');
});

test('renew an expired preview, page rule receipts and exceptions, then recover a retirement', async ({
  page,
  desk,
}) => {
  await findings(desk.app, 23);
  await page.goto(desk.origin + '/work');
  await fail(page, 'workflow.rules_list');
  await button(page, 'Workflow rules').click();
  await button(page, 'Retry').click();
  await button(page, 'New rule').click();
  const name = 'Review typography';
  const reason = 'Check the revised layout';
  await field(page, 'Rule name').fill(name);
  await field(page, 'Repository').fill('sample/site');
  await field(page, 'Request a timed exception').check();
  await field(page, 'Reason').fill(reason);
  await fail(page, 'workflow.rules_preview');
  const preview = button(page, 'Preview rule');
  await preview.click();
  await expect(page.getByRole('alert')).toContainText('The request failed');
  await expect(field(page, 'Rule name')).toHaveValue(name);

  // Use an actual preview issued eleven minutes ago. Activation still goes to the server.
  const earlier = context(desk.app, desk.accountId, new Date(Date.now() - 11 * 60_000));
  const old = await invoke(earlier, 'workflow.rules_preview', {
    name,
    kind: 'finding',
    filters: { repo: 'sample/site' },
    actions: { exception: { days: 7, reason } },
  });
  await page.route(
    endpoint('workflow.rules_preview'),
    (route) => route.fulfill({ json: { result: old } }),
    { times: 1 }
  );
  await preview.click();
  const activate = button(page, 'Activate rule');
  await activate.click();
  const warning = page.getByRole('alert');
  await expect(warning).toContainText('choose Preview rule again');
  await expect(warning).toBeFocused();
  await expect(activate).toHaveCount(0);
  await expect(page.getByRole('region', { name: 'Rule preview' })).toHaveCount(0);
  await expect(field(page, 'Rule name')).toHaveValue(name);
  await expect(field(page, 'Repository')).toHaveValue('sample/site');
  await expect(field(page, 'Request a timed exception')).toBeChecked();
  await expect(field(page, 'Reason')).toHaveValue(reason);
  expect(await desk.app`select name from workflow_rules`).toHaveLength(0);
  await preview.press('Enter');
  await expect(warning).toHaveCount(0);
  await expect(page.getByText('23 active matches')).toBeVisible();
  await activate.click();
  await expect(page.getByText(/Rule activated/)).toBeVisible();
  await processWorkflow(desk.app, new Date());
  await fail(page, 'workflow.applications');
  await button(page, 'Refresh').click();
  await button(page, 'Retry').click();
  const receipts = list(page, 'Application history').getByRole('link');
  await forward(page, receipts, 3);
  await button(page, 'New rule').click();
  await button(page, 'Cancel').click();
  await expect(receipts).toHaveCount(3);
  await previous(page, receipts);
  await fail(page, 'workflow.exceptions_list');
  await button(page, 'Risk exceptions').click();
  await button(page, 'Retry').click();
  const requests = list(page, 'Risk exception register').getByRole('link');
  await forward(page, requests, 3);
  await previous(page, requests);
  const href = z.string().parse(await requests.first().getAttribute('href'));
  await requests.first().press('Enter');
  await expect(page).toHaveURL(desk.origin + href);
  await expect(page.getByRole('heading', { name: 'Pending risk exception' })).toBeVisible();
  await button(page, 'View in risk register').click();
  await expect(requests).toHaveCount(1);
  await button(page, 'Workflow rules').click();
  const retire = button(page, 'Retire');
  await retire.press('Enter');
  await page.keyboard.press('Escape');
  await expect(retire).toBeFocused();
  await retire.click();
  await fail(page, 'workflow.rules_remove');
  const confirm = button(page, 'Confirm retirement');
  await confirm.click();
  await expect(page.getByRole('dialog').getByRole('alert')).toContainText('The request failed');
  await confirm.click();
  await expect(page.getByText(/Rule retired/)).toBeVisible();
  await expect(receipts).toHaveCount(20);
  await button(page, 'Risk exceptions').click();
  await field(page, 'State').selectOption('pending');
  await expect(page.getByText('No matching risk exceptions.')).toBeVisible();
  await field(page, 'State').selectOption('superseded');
  await expect(requests).toHaveCount(20);
});

test('verify an alert rule receipt against the created case and review tasks', async ({
  page,
  desk,
}) => {
  await desk.app`insert into alerts(detection_id,severity,first_event_at,last_event_at,event_count)
    select id,'medium',now(),now(),2 from detections limit 1`;
  await page.goto(desk.origin + '/work');
  await button(page, 'Workflow rules').click();
  await button(page, 'New rule').click();
  await field(page, 'Rule name').fill('Assign a case review');
  await field(page, 'Record type').selectOption('alert');
  await field(page, 'Start case review').check();
  await field(page, 'Assign owner').selectOption(desk.accountId);
  await field(page, 'Add label').fill('Check layout');
  await button(page, 'Preview rule').click();
  await expect(page.getByText('1 active match')).toBeVisible();
  await button(page, 'Activate rule').click();
  await expect(page.getByText(/Rule activated/)).toBeVisible();
  await processWorkflow(desk.app, new Date());
  await processPlaybooks(desk.app, new Date());
  await button(page, 'Refresh').click();
  const history = list(page, 'Application history');
  await expect(history).toContainText('Review requested');
  await expect(history.getByRole('link')).toHaveCount(0);
  await history.getByText('Outcome').click();
  const [item] =
    await desk.app`select distinct a.case_id from alerts a join playbook_runs r on r.case_id=a.case_id
    join playbook_tasks t on t.run_id=r.id where r.mode='workflow'`;
  await expect(history).toContainText(z.guid().parse(item?.case_id));
  await button(page, 'Queue').click();
  await expect(list(page, 'Active tickets')).toContainText('Check layout');
  await expect(list(page, 'Active tickets').getByRole('link')).toHaveAttribute(
    'href',
    '/cases/' + z.guid().parse(item?.case_id)
  );
});

test('keep an independent decision when another reviewer has the approval dialog open', async ({
  page,
  desk,
}) => {
  const finding = await findings(desk.app);
  const [reviewer] = await desk.owner`insert into accounts(email,display_name,role)
    values ('reviewer@example.test','Reviewer','admin') returning id`;
  const other = context(desk.app, z.guid().parse(reviewer?.id));
  const request = z.object({ id: z.guid() }).parse(
    await invoke(other, 'workflow.exceptions_request', {
      finding_id: finding,
      days: 7,
      reason: 'Check the new report',
    })
  );
  await desk.app`update workflow_policy set require_review=true`;
  await page.goto(desk.origin + '/work');
  await button(page, 'Risk exceptions').click();
  const decline = button(page, 'Decline');
  await decline.press('Enter');
  await page.keyboard.press('Escape');
  await expect(decline).toBeFocused();
  const approve = button(page, 'Approve');
  await approve.press('Enter');
  const note = field(page, 'Decision note');
  await expect(note).toBeFocused();
  await note.fill('Unsubmitted');
  await note.press('Tab');
  await expect(button(page, 'Cancel')).toBeFocused();
  await button(page, 'Cancel').click();
  await expect(approve).toBeFocused();
  await approve.click();
  await expect(note).toHaveValue('');
  await note.fill('Reviewed today');
  await invoke(other, 'workflow.exceptions_decide', {
    id: request.id,
    decision: 'decline',
    note: 'Keep working',
  });
  const release = await pause(page, 'workflow.exceptions_decide');
  try {
    await button(page, 'Confirm approval').click();
    await expect(button(page, 'Cancel')).toBeDisabled();
    await page.keyboard.press('Escape');
    await expect(page.getByRole('dialog')).toBeVisible();
  } finally {
    release();
  }
  await expect(page.getByRole('dialog').getByRole('alert')).toContainText('changed');
  await expect(note).toHaveValue('Reviewed today');
  await button(page, 'Cancel').click();
  await button(page, 'Refresh').click();
  const requests = list(page, 'Risk exception register');
  await expect(requests).toContainText('Keep working');
  await expect(requests).toContainText('Declined');
  await expect(approve).toHaveCount(0);
  expect(await desk.app`select status from findings`).toEqual([{ status: 'open' }]);
});

test('validate request duration, supersede an approval and lapse an undecided request', async ({
  page,
  desk,
}) => {
  const finding = await findings(desk.app);
  const url = desk.origin + '/findings/' + finding;
  await page.goto(url);
  const status = field(page, 'New status');
  const request = status.locator('option[value="request"]');
  await status.selectOption('request');
  const days = field(page, 'Duration (days)');
  await expect(days).toHaveValue('30');
  await page.getByLabel('Submit as pending for review instead of accepting immediately').check();
  const reason = field(page, 'Business justification');
  await reason.fill('Wait for review');
  for (const value of ['0', '1.5', '91', '']) {
    await days.fill(value);
    await button(page, 'Request risk exception').click();
    await expect(page.locator('input:invalid')).toHaveCount(1);
    await expect(days).toBeFocused();
  }
  await days.fill('90');
  await button(page, 'Request risk exception').click();
  await expect(page.getByRole('heading', { name: 'Pending risk exception' })).toBeVisible();
  await expect(request).toHaveCount(0);
  await button(page, 'View in risk register').click();
  await expect(list(page, 'Risk exception register')).toContainText('requested 90 days');
  await button(page, 'Approve').click();
  await field(page, 'Decision note').fill('Review again next quarter');
  await button(page, 'Confirm approval').click();
  await expect(page.getByText('Exception approved.')).toBeVisible();
  await list(page, 'Risk exception register').getByRole('link').click();
  await expect(page.getByRole('heading', { name: 'Active accepted risk' })).toBeVisible();
  await expect(request).toHaveCount(0);
  await status.selectOption('triaged');
  await field(page, 'Reason').fill('Return to active review');
  await button(page, 'Save status').click();
  await expect(page.getByText('triaged - Return to active review')).toBeVisible();
  await status.selectOption('request');
  await page.getByLabel('Submit as pending for review instead of accepting immediately').check();
  await days.fill('1');
  await field(page, 'Business justification').fill('One more day');
  await button(page, 'Request risk exception').click();
  await expect(page.getByRole('heading', { name: 'Pending risk exception' })).toBeVisible();
  await processWorkflow(desk.app, new Date(Date.now() + 8 * 86400000));
  await button(page, 'View in risk register').click();
  const requests = list(page, 'Risk exception register');
  await expect(requests).toContainText('Expired');
  await expect(requests).toContainText('Superseded');
  await expect(button(page, 'Approve')).toHaveCount(0);
  await processWorkflow(desk.app, new Date(Date.now() + 91 * 86400000));
  expect(await desk.app`select status from findings`).toEqual([{ status: 'triaged' }]);
  // Critical findings support formal risk exceptions capped at 30 days with required compensating controls.
  await desk.app`update findings set severity='critical'`;
  await page.goto(url);
  await expect(status).toBeVisible();
  await status.selectOption('request');
  await expect(field(page, 'Duration (days)')).toHaveValue('14');
  await expect(field(page, 'Duration (days)')).toHaveAttribute('max', '30');
  await expect(field(page, 'Compensating controls (required for critical)')).toHaveAttribute(
    'required',
    ''
  );
});

test('read long report sections and the latest comments, then leave a missing finding', async ({
  page,
  desk,
}) => {
  const finding = await findings(desk.app, 2);
  const [sparse] = await desk.app`select id from findings where id<>${finding}`;
  await desk.app`update findings set description='Review heading levels',remediation='Keep the heading order',
    location=jsonb_build_object('lines',array(select generate_series(1,120))),
    evidence=jsonb_build_object('examples',array(select generate_series(1,120))) where id=${finding}`;
  await desk.app`insert into finding_comments(finding_id,author_kind,author_id,body,created_at)
    select ${finding},'account',${desk.accountId},'Note ' || n,now()+n*interval '1 second'
    from generate_series(1,101) n`;
  const base = desk.origin + '/findings/';
  await page.goto(base + finding);
  await expect(page.getByText('Review heading levels')).toBeVisible();
  await expect(page.getByText('Keep the heading order')).toBeVisible();
  for (const title of ['Location', 'Evidence']) {
    const section = page.locator('details').filter({ has: page.getByText(title, { exact: true }) });
    await section.locator('summary').press('Enter');
    const body = section.locator('pre');
    await expect(body).toContainText('120');
    await body.press('End');
    await expect.poll(() => body.evaluate((pre) => pre.scrollTop)).toBeGreaterThan(0);
  }
  await expect(page.getByRole('heading', { name: 'Comments (101)' })).toBeVisible();
  await expect(page.getByText('Showing the latest 100 comments.')).toBeVisible();
  await expect(page.getByText('Note 101', { exact: true })).toBeVisible();
  await expect(page.getByText('Note 1', { exact: true })).toHaveCount(0);
  await page.goto(base + z.guid().parse(sparse?.id));
  await expect(page.getByRole('heading', { name: 'Comments (0)' })).toBeVisible();
  await expect(page.getByText('Location', { exact: true })).toHaveCount(0);
  await expect(page.getByText('Evidence', { exact: true })).toHaveCount(0);
  await page.goto(base + randomUUID());
  await expect(page.getByRole('alert')).toContainText('This item is unavailable');
  await expect(button(page, 'Developer handoff')).toHaveCount(0);
  await page.getByRole('link', { name: 'Back to findings' }).click();
  await expect(list(page, 'Active groups')).toBeVisible();
});

test('recover triage, reopen fixed items and preserve a false positive after a later report', async ({
  page,
  desk,
}) => {
  await desk.app`insert into assets(kind,key,name) values('repo','repo:sample/site','sample/site')`;
  const report = (when: Date) =>
    invoke(context(desk.app, desk.accountId, when), 'findings.file', {
      source: 'scanner',
      asset_key: 'repo:sample/site',
      rule_id: 'layout',
      title: 'Heading order',
      severity: 'high',
    });
  const earlier = new Date(Date.now() - 86400000);
  const { id } = z.object({ id: z.guid() }).parse(await report(earlier));
  await page.goto(desk.origin + '/findings/' + id);
  const status = field(page, 'New status');
  const reason = field(page, 'Reason');
  const save = button(page, 'Save status');
  await status.selectOption('triaged');
  await reason.fill('Ready for review');
  await fail(page, 'findings.triage');
  await save.click();
  await expect(page.getByRole('alert')).toContainText('The request failed');
  await expect(reason).toHaveValue('Ready for review');
  await save.click();
  await expect(page.getByText('triaged - Ready for review')).toBeVisible();
  async function transition(next: string, note: string) {
    await status.selectOption(next);
    await reason.fill(note);
    await save.click();
    await expect(page.getByText(next + ' - ' + note, { exact: true })).toBeVisible();
  }
  await transition('awaiting_promotion', 'Review after release');
  await transition('fixed', 'Change verified');
  await expect(status.locator('option[value=request]')).toHaveCount(0);
  await transition('open', 'Check again');
  await transition('fixed', 'Rechecked');
  await report(earlier);
  await page.reload();
  await expect(page.locator('main header').getByText('Fixed', { exact: true })).toBeVisible();
  await report(new Date(Date.now() + 1000));
  await page.reload();
  await expect(page.locator('main header').getByText('Open', { exact: true })).toBeVisible();
  await transition('false_positive', 'Intentional presentation');
  await report(new Date(Date.now() + 2000));
  await page.reload();
  await expect(
    page.locator('main header').getByText('False positive', { exact: true })
  ).toBeVisible();
  await expect(page.getByText('Intentional presentation', { exact: true })).toBeVisible();
});

test('recheck member handoff rights and cancel a delayed file before leaving the dialog', async ({
  page,
  desk,
}) => {
  const finding = await findings(desk.app);
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.goto(desk.origin + '/findings/' + finding);
  const assign = button(page, 'Assign to me');
  await fail(page, 'findings.assign');
  await assign.click();
  await expect(page.getByRole('alert')).toContainText('The request failed');
  await assign.click();
  const clear = button(page, 'Clear owner');
  await expect(clear).toBeVisible();
  const open = button(page, 'Developer handoff');
  await open.press('Enter');
  const dialog = page.getByRole('dialog');
  await expect(button(dialog, 'Issue draft')).toHaveAttribute('aria-pressed', 'true');
  await field(page, 'Issue preview').press('Tab');
  await expect(button(dialog, 'Copy Markdown')).toBeFocused();
  await page.keyboard.press('Shift+Tab');
  await expect(field(page, 'Issue preview')).toBeFocused();
  const files: string[] = [];
  page.on('download', (file) => files.push(file.suggestedFilename()));
  const release = await pause(page, 'sharing.prepare');
  const response = page.waitForResponse(endpoint('sharing.prepare'));
  try {
    await button(dialog, 'Save issue file').click();
    await expect(button(dialog, 'Close')).toBeDisabled();
    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);
    await expect(open).toBeFocused();
  } finally {
    release();
  }
  const result = await response;
  expect(result.ok()).toBe(true);
  await result.finished();
  await clear.click();
  await expect(assign).toBeVisible();
  await open.click();
  await expect(dialog).toContainText('Only the current assignee');
  await expect(button(dialog, 'Issue draft')).toHaveCount(0);
  await expect(button(dialog, 'Link existing ticket')).toHaveCount(0);
  await button(dialog, 'History').click();
  await expect(dialog).toContainText('No ticket changes yet.');
  expect(files).toHaveLength(0);
});

test('respect the ticket limit and recover stale and interrupted changes without overwriting a second tab', async ({
  page,
  desk,
}) => {
  const finding = await findings(desk.app);
  await desk.app`insert into sharing_events(finding_id,actor_account_id,link_id,sequence_no,provider,reference,state,action,at)
    select ${finding},${desk.accountId},gen_random_uuid(),n,'jira','STYLE-' || n,'open','linked',now()
    from generate_series(1,20) n`;
  const other = await page.context().newPage();
  const dialog = page.getByRole('dialog');
  const target = (root: Page) =>
    root.getByRole('dialog').getByRole('listitem').filter({ hasText: 'STYLE-20' });
  for (const tab of [page, other]) {
    await tab.goto(desk.origin + '/findings/' + finding);
    await button(tab, 'Developer handoff').click();
    await button(tab, 'Tickets (20)').click();
    await expect(tab.getByRole('dialog')).toContainText('Remove a link before adding another');
    await expect(button(tab, 'Link existing ticket')).toHaveCount(0);
    await button(target(tab), 'Edit status').click();
  }
  await field(page, 'Ticket status').selectOption('done');
  await field(other, 'Ticket status').selectOption('blocked');
  await button(other, 'Save ticket status').click();
  await expect(target(other)).toContainText('Blocked');
  await other.close();
  await button(page, 'Save ticket status').click();
  await expect(dialog.getByRole('alert')).toContainText('linked tickets changed');
  await button(dialog, 'Refresh handoff').click();
  await expect(target(page)).toContainText('Blocked');
  await button(target(page), 'Remove link').click();
  await button(dialog, 'Confirm removal').click();
  await button(dialog, 'Link existing ticket').click();
  await field(page, 'Tracker').selectOption('linear');
  const key = field(page, 'Ticket key');
  await key.fill('STYLE-21');
  await fail(page, 'sharing.record');
  await button(dialog, 'Link ticket').click();
  await expect(dialog.getByRole('alert')).toContainText('The request failed');
  await expect(key).toHaveValue('STYLE-21');
  await button(dialog, 'Link ticket').click();
  await expect(button(dialog, 'Tickets (20)')).toBeVisible();
  await expect(dialog.getByText('Linear STYLE-21', { exact: true })).toBeVisible();
  await expect(target(page)).toHaveCount(0);
  await button(dialog, 'History').click();
  await expect(target(page)).toHaveCount(3);
  await expect(target(page).first()).toContainText('Removed');
  await expect(target(page).nth(1)).toContainText('Updated');
  await expect(target(page).nth(1)).toContainText('Blocked');
  await expect(target(page).last()).toContainText('Linked');
  expect(
    await desk.app`select state,action from sharing_events where sequence_no>20 order by sequence_no`
  ).toEqual([
    { state: 'blocked', action: 'updated' },
    { state: 'blocked', action: 'removed' },
    { state: 'open', action: 'linked' },
  ]);
});

test('preserve the rule draft after a name conflict or the active rule limit', async ({
  page,
  desk,
}) => {
  await desk.app`insert into workflow_rules (name,kind,filters,actions)
    values ('Typography','finding','{}','{"label":"Review"}')`;
  await page.goto(desk.origin + '/work');
  await button(page, 'Workflow rules').click();
  const create = button(page, 'New rule');
  await create.click();
  const name = field(page, 'Rule name');
  const label = field(page, 'Add label');
  const preview = button(page, 'Preview rule');
  const activate = button(page, 'Activate rule');
  const warning = page.getByRole('alert');
  await name.fill('typography');
  await label.fill('Check line breaks');
  await preview.click();
  await activate.click();
  await expect(warning).toContainText('unique name');
  await expect(warning).not.toContainText(/expired|reload/i);
  await expect(activate).toHaveCount(0);
  await name.fill('Line breaks');
  await expect(warning).toHaveCount(0);
  await expect(label).toHaveValue('Check line breaks');
  await preview.click();
  await fail(page, 'workflow.rules_save');
  await activate.click();
  await expect(warning).toContainText('The request failed');
  await activate.click();
  await expect(page.getByText(/Rule activated/)).toBeVisible();
  await desk.app`insert into workflow_rules (name,kind,filters,actions)
    select 'Example ' || n,'finding','{}','{"label":"Review"}'
    from generate_series(1,98) n`;
  await create.click();
  await name.fill('Spacing');
  await label.fill('Check margins');
  await preview.click();
  await activate.click();
  await expect(warning).toContainText('100 active rules');
  await expect(warning).toBeFocused();
  await expect(name).toHaveValue('Spacing');
  await expect(label).toHaveValue('Check margins');
  await expect(activate).toHaveCount(0);
  await expect(preview).toBeEnabled();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
  ).toBeLessThanOrEqual(1);
  await button(page, 'Cancel').click();
  await expect(list(page, 'Active rules').getByRole('listitem')).toHaveCount(100);
  await expect(page.getByText('Spacing', { exact: true })).toHaveCount(0);
});

test('accept a critical finding as formal risk, revoke early, and export neutralized risk register CSV', async ({
  page,
  desk,
}) => {
  const finding = await findings(desk.app);
  await desk.app`update findings set severity = 'critical', title = '=CMD("calc") Critical TLS issue' where id = ${finding}`;
  await page.goto(desk.origin + '/findings/' + finding);
  const status = field(page, 'New status');
  await status.selectOption('request');
  await expect(field(page, 'Duration (days)')).toHaveValue('14');
  await field(page, 'Compensating controls (required for critical)').fill(
    'mTLS ingress allowlist enforced on private VPC'
  );
  await field(page, 'Business justification').fill('Deferred until scheduled maintenance window');
  await button(page, 'Accept risk (formal exception)').click();
  await expect(page.getByText('Risk exception approved and recorded.')).toBeVisible();
  const activeCard = page.getByRole('region', { name: 'Active accepted risk' });
  await expect(activeCard).toBeVisible();
  await expect(activeCard).toContainText('mTLS ingress allowlist enforced on private VPC');

  await button(page, 'Revoke early').click();
  await field(page, 'Revocation note').fill('Patch shipped ahead of schedule');
  await button(page, 'Confirm revocation').click();
  await expect(
    page.getByText('Risk exception revoked. Finding returned to active queue.')
  ).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Active accepted risk' })).toHaveCount(0);

  await page.goto(desk.origin + '/work');
  await button(page, 'Risk exceptions').click();
  await expect(page.getByRole('heading', { name: 'Risk exception register' })).toBeVisible();
  const register = list(page, 'Risk exception register');
  await expect(register).toContainText('Revoked');
  await expect(register).toContainText('Patch shipped ahead of schedule');
  await expect(register).toContainText('mTLS ingress allowlist enforced on private VPC');

  const downloadPromise = page.waitForEvent('download');
  await button(page, 'Export CSV').click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe('panoptes-risk-exceptions.csv');
  const csv = await readFile(await download.path(), 'utf8');
  expect(csv).toContain('"\'=CMD(""calc"") Critical TLS issue"');
  expect(csv).toContain('Patch shipped ahead of schedule');
});

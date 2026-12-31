import type { Locator, Page } from '@playwright/test';
import { expect, test } from './desk.js';
import { seedActivityJobs, seedProviderCoverage } from './providers-fixture.js';

const button = (scope: Page | Locator, name: string) =>
  scope.getByRole('button', { name, exact: true });
const table = (page: Page, name: string) => page.getByRole('table', { name, exact: true });
const endpoint = (name: string) => '**/api/v1/capabilities/' + name;
const fits = async (page: Page) =>
  expect
    .poll(() => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1))
    .toBe(true);

// A wide table should be its own keyboard scroll stop. Compact cards and short
// tables that fit have no extra stop. Measure the actual layout in each project.
async function browseTable(page: Page, name: string) {
  const frame = table(page, name).locator('..');
  await expect(frame).toBeVisible();
  const overflow = await frame.evaluate((el) => el.scrollWidth > el.clientWidth + 1);
  if (!overflow) {
    await expect(frame).not.toHaveAttribute('tabindex');
    await expect(frame).not.toHaveAttribute('role');
    return false;
  }
  await expect(frame).toHaveAccessibleName(name + ' horizontal scroll');
  await expect(frame).toHaveAttribute('tabindex', '0');
  await frame.press('ArrowRight');
  await expect.poll(() => frame.evaluate((el) => el.scrollLeft)).toBeGreaterThan(0);
  await frame.press('Home');
  return true;
}

test('dismiss a team action and recheck access before a pending revocation', async ({
  page,
  desk,
}) => {
  await desk.app`insert into accounts (role,email,display_name)
    values ('member','day@example.test','Day shift')`;
  await desk.app`insert into api_tokens (name,owner_account_id,token_hash,prefix,scopes,expires_at)
    values ('Queue display',${desk.accountId},gen_random_uuid()::text,'inactive',array['read'],now()+interval '1 day')`;
  await page.goto(desk.origin + '/people');
  const dialog = page.getByRole('dialog');
  const row = page.getByRole('listitem').filter({ hasText: 'Day shift' });
  const suspend = button(row, 'Suspend access for Day shift');
  await suspend.press('Enter');
  await expect(dialog).toContainText('Day shift');
  await page.keyboard.press('Escape');
  await expect(dialog).toHaveCount(0);
  await expect(suspend).toBeFocused();
  await expect(row).toContainText('Active');
  await page.goto(desk.origin + '/tokens');
  const revoke = button(page, 'Revoke Queue display');
  await revoke.press('Enter');
  await expect(dialog).toContainText('Queue display');
  await page.keyboard.press('Escape');
  await expect(dialog).toHaveCount(0);
  await expect(revoke).toBeFocused();
  await revoke.click();
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await button(dialog, 'Revoke token').click();
  await expect(dialog.getByRole('alert')).toContainText('not allowed');
  await button(dialog, 'Cancel').click();
  expect(
    await desk.app`select count(*)::int as active from api_tokens where revoked_at is null`
  ).toEqual([{ active: 1 }]);

  for (const [path, name] of [
    ['/tokens', 'API tokens'],
    ['/audit', 'Audit log'],
  ] as const) {
    await page.goto(desk.origin + path);
    await expect(
      page.getByRole('heading', { name: 'Administrator access required' })
    ).toBeVisible();
    await expect(table(page, name)).toHaveCount(0);
    await expect(page.getByRole('link', { name, exact: true })).toHaveCount(0);
    await page.getByRole('link', { name: 'Return to the rundown' }).press('Enter');
    await expect(page.getByRole('heading', { name: 'Rundown', exact: true })).toBeVisible();
  }
});

test('keyboard token setup locks during submit, clears its result and rechecks the list', async ({
  page,
  desk,
}) => {
  // Use an inert display value and a no-storage clipboard. No usable grant is issued.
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
  const held = Promise.withResolvers<void>();
  let submissions = 0;
  await page.route(endpoint('tokens.create'), async (route) => {
    submissions++;
    await held.promise;
    await route.fulfill({
      json: {
        result: {
          id: 'fixture',
          name: 'Queue display',
          prefix: 'inactive',
          scopes: ['read'],
          token: 'Display sample only',
          expires_at: '2030-01-01T00:00:00.000Z',
        },
      },
    });
  });
  await page.route(endpoint('tokens.list'), (route) => route.abort(), { times: 1 });
  await page.goto(desk.origin + '/tokens');
  await expect(page.getByRole('alert')).toContainText('request failed');
  await button(page, 'Refresh').press('Enter');
  await expect(page.getByText(/No API tokens yet/)).toBeVisible();
  const dialog = page.getByRole('dialog');
  const open = button(page.getByRole('main'), 'Create token');
  await open.press('Enter');
  const field = (name: string) => dialog.getByLabel(name, { exact: true });
  const submit = button(dialog, 'Create token');
  await field('Name').fill('Queue display');
  await field('Name').press('Enter');
  await expect(submit).toBeDisabled();
  await field('Repository').fill('wrong project');
  await expect(dialog.getByRole('alert')).toContainText('repository');
  await field('Repository').fill('demo/orders');
  await field('Branch').fill('main');
  await expect(field('Workspace')).toHaveValue('.');
  await expect(submit).toBeEnabled();
  await field('Purpose').selectOption('custom');
  await field('Name').fill('   ');
  await expect(submit).toBeDisabled();
  await field('Name').fill('Queue display');
  for (const days of ['1', '365']) {
    await field('Expires after (days)').fill(days);
    await expect(submit).toBeEnabled();
  }
  try {
    await field('Name').press('Enter');
    await expect(button(dialog, 'Creating...')).toBeDisabled();
    await expect(button(dialog, 'Cancel')).toBeDisabled();
    await page.keyboard.press('Escape');
    await expect(dialog).toBeVisible();
    await field('Name').press('Enter');
    await desk.app`insert into api_tokens (name,owner_account_id,token_hash,prefix,scopes,expires_at)
      values ('Queue display',${desk.accountId},gen_random_uuid()::text,'inactive',array['read'],now()+interval '365 days')`;
  } finally {
    held.resolve();
  }
  const copy = button(dialog, 'Copy token');
  await copy.press('Enter');
  await expect(dialog.getByRole('status')).toContainText('Copying failed');
  await copy.press('Enter');
  await expect(dialog.getByRole('status')).toContainText('Token copied to clipboard');
  await page.keyboard.press('Escape');
  await expect(dialog).toHaveCount(0);
  await expect(open).toBeFocused();
  await expect(page.getByTestId('token-value')).toHaveCount(0);
  await expect(button(page, 'Revoke Queue display')).toBeVisible();
  await open.click();
  await expect(field('Name')).toHaveValue('');
  await expect(field('Purpose')).toHaveValue('report');
  await expect(copy).toHaveCount(0);
  await button(dialog, 'Cancel').press('Enter');
  expect(submissions).toBe(1);
  await browseTable(page, 'API tokens');
  await fits(page);
  const initial = page.viewportSize();
  await page.setViewportSize({ width: 340, height: 760 });
  const compact = table(page, 'API tokens').getByRole('row').filter({ hasText: 'Queue display' });
  await expect(compact.locator('[data-label="Access"]')).toBeVisible();
  await expect(compact.locator('[data-label="State"]')).toBeVisible();
  await browseTable(page, 'API tokens');
  await fits(page);
  if (initial) await page.setViewportSize(initial);
  const pending = Promise.withResolvers<void>();
  await page.route(endpoint('tokens.revoke'), async (route) => {
    await pending.promise;
    await route.continue();
  });
  try {
    await button(page, 'Revoke Queue display').click();
    await button(dialog, 'Revoke token').press('Enter');
    await expect(button(dialog, 'Revoking...')).toBeDisabled();
    await expect(button(dialog, 'Cancel')).toBeDisabled();
    await page.keyboard.press('Escape');
    await expect(dialog).toBeVisible();
  } finally {
    pending.resolve();
  }
  await expect(table(page, 'API tokens')).toContainText('Revoked');
  await expect(button(page, 'Revoke Queue display')).toHaveCount(0);
});

test('recover a filtered audit read and browse long arguments in a compact record', async ({
  page,
  desk,
}) => {
  const args = desk.app.json({ summary: 'Displayed safely. '.repeat(260), note: '[redacted]' });
  await desk.app`insert into audit_log (actor_kind,capability,outcome,error_code,args)
    values ('system','auth.failed','denied','unauthenticated','{}'),
    ('system','tokens.create','error','invalid_input',${args})`;
  const source = endpoint('audit.search');
  await page.goto(desk.origin + '/audit');
  const records = table(page, 'Audit log');
  const capability = page.getByLabel('Capability', { exact: true });
  const outcome = page.getByLabel('Outcome', { exact: true });
  await capability.selectOption('auth.failed');
  await expect(records).toContainText('Denied');
  await expect(records).toContainText('Unauthenticated');
  await capability.selectOption('tokens.create');
  await expect(records).toContainText('Invalid input');
  await page.route(source, (r) => r.abort(), { times: 1 });
  await outcome.selectOption('error');
  await expect(records.getByRole('alert')).toContainText('request failed');
  await expect(records.getByText('Invalid input', { exact: false })).toHaveCount(0);
  await button(page, 'Refresh').press('Enter');
  await expect(capability).toHaveValue('tokens.create');
  await expect(outcome).toHaveValue('error');
  const row = records.getByRole('row').filter({ hasText: 'tokens.create' });
  await expect(row).toContainText('The platform');
  await expect(row).toContainText('None');
  await expect(row).toContainText('[redacted]');
  await browseTable(page, 'Audit log');
  const argumentsBox = row.locator('pre');
  await argumentsBox.scrollIntoViewIfNeeded();
  await argumentsBox.hover();
  await page.mouse.wheel(0, 300);
  await expect.poll(() => argumentsBox.evaluate((el) => el.scrollTop)).toBeGreaterThan(0);
  await argumentsBox.press('Home');
  await expect.poll(() => argumentsBox.evaluate((el) => el.scrollTop)).toBe(0);
  await fits(page);
  await page.setViewportSize({ width: 340, height: 760 });
  await expect(row.locator('[data-label="Arguments"]')).toBeVisible();
  await expect(row.locator('[data-label="Target"]')).toBeVisible();
  await browseTable(page, 'Audit log');
  await fits(page);
  await page.getByLabel('Actor', { exact: true }).selectOption('me');
  await expect(records).toContainText('No audit entries match these filters.');
});

test('review absent evidence, current work, retained history and report table navigation', async ({
  page,
  desk,
}) => {
  await page.goto(desk.origin + '/reports');
  const coverage = table(page, 'Coverage and gaps');
  const controls = table(page, 'Control evidence');
  const retention = page.getByRole('region', { name: 'Activity retention' });
  const refresh = button(page, 'Refresh');
  await expect(coverage).toContainText('No recognized application events');
  await expect(coverage).toContainText('No feed in the current configuration.');
  await expect(retention).toContainText('No cleanup recorded.');
  await expect(
    controls.getByRole('row').filter({ hasText: 'No check here' }).first()
  ).toContainText('N/A');
  await expect(
    controls
      .getByRole('row')
      .filter({ hasText: 'Open findings across' })
      .first()
      .getByRole('cell', { name: '0', exact: true })
  ).toBeVisible();
  await expect(page.getByText('No handoff outcomes recorded in this period.')).toBeVisible();

  await seedProviderCoverage(desk.app);
  await desk.app`insert into assets (kind,key,name) values ('repo','orders','Orders')`;
  await desk.app`insert into findings (title,asset_id,fingerprint,rule_id,status,severity,source,
    first_seen_at,resolved_at,suppressed_reason)
    select title,id,title,'review',status,'critical','scanner',now()-interval '10 days',
      case when status <> 'open' then now()-interval '1 day' end,
      case when status='accepted_risk' then 'Temporary decision' end
    from (values ('Open item','open'),('Deferred item','accepted_risk'),('Past item','fixed')) f(title,status)
    cross join (select id from assets where key='orders') a`;
  await desk.app`insert into response_actions(action,state,target_kind,target_id,source,digest,reason,
      expires_at,proposed_by_kind,proposed_by_id,started_at)
    values ('review','done','identity','sample','manual-staging',repeat('1',64),'Review access',
      now()+interval '1 day','account',${desk.accountId},now()-interval '2 days')`;
  await desk.owner`insert into report_retention_runs(day,cutoff,updated_at,removed,batches,complete)
    values (current_date,now()-interval '13 months',now(),3,1,false)`;
  await refresh.click();
  await expect(retention).toContainText('More batches remain.');
  await expect(table(page, 'Operator handoffs')).toContainText('done');
  for (const state of ['Current', 'Stale', 'Disabled', 'Failed', 'Missing']) {
    await expect(coverage.getByRole('cell', { name: state, exact: true }).first()).toBeVisible();
  }
  await expect(table(page, 'Detections')).toContainText('Missing');
  await expect(table(page, 'Accepted risks')).toContainText('Temporary decision');
  await fits(page);
  const names = [
    'Finding changes',
    'Time to fix',
    'Highest open risks',
    'Most overdue findings',
    'Accepted risks',
    'Operator handoffs',
    'Coverage and gaps',
    'Detections',
    'Control evidence',
    'Weekly changes',
  ];
  for (const name of names) await browseTable(page, name);
  const initial = page.viewportSize();
  await page.setViewportSize({ width: 320, height: 760 });
  const enlarged = await page.addStyleTag({ content: 'html{font-size:200% !important}' });
  let scrolled = 0;
  for (const name of names) if (await browseTable(page, name)) scrolled++;
  expect(scrolled).toBeGreaterThan(0);
  await enlarged.evaluate((el) => {
    el.parentNode?.removeChild(el);
  });
  if (initial) await page.setViewportSize(initial);
  await desk.owner`update report_retention_runs set complete=true,batches=2,removed=5`;
  await refresh.press('Enter');
  await expect(retention).toContainText('removed 5 events');
  await expect(retention).toContainText('Completed');
  await expect(retention).not.toContainText('More batches remain.');
  await page.evaluate(() => {
    window.print = () => {
      throw new Error('Print unavailable');
    };
  });
  await button(page, 'Print').press('Enter');
  await expect(page.getByRole('alert')).toContainText('could not export');
  await refresh.click();
  await expect(button(page, 'Print')).toBeEnabled();
  await expect(page.getByRole('alert')).toHaveCount(0);
});

test('acknowledge a stale inbox row and clear only the final unread page as a member', async ({
  page,
  desk,
}) => {
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await desk.app`insert into cases (title,severity,written_by_kind)
    select 'Queue review '||n||repeat('X',140),'medium','system' from generate_series(1,26)n`;
  await page.goto(desk.origin + '/inbox');
  const inbox = table(page, 'Notifications');
  const mark = inbox.getByRole('button', { name: /^Mark read/ });
  await expect(mark).toHaveCount(25);
  await expect(page.getByText('Administrators manage team delivery.')).toBeVisible();
  await browseTable(page, 'Notifications');
  await fits(page);
  const zoom = await page.addStyleTag({ content: 'html{font-size:200% !important}' });
  await browseTable(page, 'Notifications');
  await zoom.evaluate((el) => {
    el.parentNode?.removeChild(el);
  });
  await page.getByRole('checkbox', { name: 'Unread only' }).check();
  await button(page, 'Next page').click();
  await expect(mark).toHaveCount(1);
  await desk.app`update inbox_recipients set read_at=now() where notice_id=(
    select id from inbox_notices order by created_at,id limit 1)`;
  await mark.press('Enter');
  await expect(page.getByText('Already read.')).toBeVisible();
  await expect(mark).toHaveCount(25);
  await expect(button(page, 'Previous page')).toHaveCount(0);
  await button(page, 'Mark page read').click();
  await expect(page.getByText('No unread notifications.')).toBeVisible();
  await page.reload();
  await expect(page.getByRole('link', { name: 'Inbox, 0 unread', exact: true })).toBeVisible();
  await expect(button(page, 'Mark page read')).toBeDisabled();
});

test('a scheduled retry stays outside the due jobs even after changing filters', async ({
  page,
  desk,
}) => {
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await seedActivityJobs(desk.app);
  await desk.app`insert into jobs(kind,state,created_at,run_after,attempts)
    values ('hunts.run','queued',now()-interval '1 minute',now()+interval '1 hour',1)`;
  await page.goto(desk.origin + '/jobs');
  const jobs = page.getByRole('list', { name: 'Jobs', exact: true });
  const waits = page.getByRole('region', { name: 'Oldest due jobs' });
  await button(page, 'Queued').press('Enter');
  await expect(jobs.getByRole('listitem')).toHaveCount(2);
  await expect(
    jobs.getByRole('listitem').filter({ hasText: 'Run an activity query' })
  ).toContainText('Eligible after');
  await expect(waits).toContainText('Evaluate activity');
  await expect(waits).not.toContainText('Run an activity query');
  await button(page, 'Failed').press('Enter');
  await expect(jobs).toContainText('Stored query failed.');
  await expect(waits).toContainText('Evaluate activity');
  await desk.app`update jobs set run_after=now()-interval '5 seconds' where state='queued' and kind='hunts.run'`;
  await button(page, 'Refresh').click();
  await expect(waits).toContainText('Run an activity query');
  await expect(jobs).toContainText('Stored query failed.');
  await expect(button(page, 'Failed')).toHaveAttribute('aria-pressed', 'true');
});

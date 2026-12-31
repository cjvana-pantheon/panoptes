import { expect, test } from './desk.js';
import { invoke } from '@panoptes/capabilities';
import { seedCase } from './investigator-fixture.js';
import { runNext } from '../apps/worker/src/loop.js';
import { seedActivityJobs } from './providers-fixture.js';
import type { Page } from '@playwright/test';

const controls = (page: Page) => ({
  button: (name: string) => page.getByRole('button', { name, exact: true }),
  link: (name: string) => page.getByRole('link', { name, exact: true }),
  text: (value: string) => page.getByText(value, { exact: true }),
  field: (name: string) => page.getByLabel(name, { exact: true }),
});
const fits = async (page: Page) => {
  await expect
    .poll(() => page.evaluate(() => document.documentElement.scrollWidth - innerWidth))
    .toBeLessThanOrEqual(1);
};

test('record examples, preview a rule, save versions and queue an evaluation', async ({
  page,
  desk,
}) => {
  const { button, link, field, text } = controls(page);
  await page.goto(desk.origin + '/detections');
  const choose = page.getByLabel(/^Application rule/);
  await choose.selectOption('repeated_exports');
  const draft = field('Rule JSON');
  await expect(draft).toHaveValue(/repeated_exports/);
  const original = await draft.inputValue();
  await button('Record example results').click();
  await expect(text('All saved examples passed. Result recorded.')).toBeVisible();
  await button('Enable rule').click();
  await expect(button('Pause rule')).toBeVisible();
  await page.reload();
  await choose.selectOption('repeated_exports');
  await button('Pause rule').click();
  await expect(button('Enable rule')).toBeVisible();
  await draft.fill('{');
  await button('Validate').click();
  await expect(text('Enter a valid JSON object.')).toBeVisible();
  await expect(button('Refresh')).toBeDisabled();
  await button('Discard changes').click();
  await expect(draft).toHaveValue(original);
  await draft.fill(original.replace('Export volume', 'Sample volume'));
  await button('Validate').click();
  await expect(text('Rule format is valid.')).toBeVisible();
  await button('Test examples').click();
  await expect(text('All examples passed.')).toBeVisible();
  await button('Save a copy').click();
  await expect(text('Choose a new key before saving a copy.')).toBeVisible();
  const copy = original.replace('repeated_exports', 'test_volume');
  await draft.fill(copy);
  await expect(button('Save a copy')).toBeDisabled();
  await button('Test examples').click();
  await button('Save a copy').click();
  await expect(choose).toHaveValue('test_volume');
  await expect(draft).toHaveValue(/test_volume/);
  await draft.fill(copy.replace('Export volume', 'Updated review'));
  await button('Test examples').click();
  await button('Save version').click();
  const version = field('Saved version');
  await expect(version).toHaveValue('2');
  await version.selectOption('1');
  await expect(draft).toHaveValue(/Export volume/);
  await expect(button('Enable rule')).toBeDisabled();
  await version.selectOption('2');
  await expect(draft).toHaveValue(/Updated review/);
  await text('Evaluate stored activity').click();
  const from = field('From (local)'),
    until = field('Until (local)');
  const end = await until.inputValue();
  const start = await from.inputValue();
  await from.fill(end);
  await expect(button('Queue evaluation')).toBeDisabled();
  await from.fill(start);
  await until.fill(start);
  await expect(page.getByRole('alert')).toContainText('positive interval');
  await until.fill(end);
  await button('Queue evaluation').click();
  await expect(text('Range queued for evaluation.')).toBeVisible();
  await button('Queue evaluation').click();
  await expect(text('This range is already queued.')).toBeVisible();
  await fits(page);
  await link('historical reviews').click();
  await expect(page).toHaveURL(desk.origin + '/hunts');
  await page.goBack();
  await button('Refresh').click();
  await link('Historical reviews').click();
  await expect(button('Start hunt')).toBeVisible();
});

test('review past activity in a worker and deliberately promote one result to a case', async ({
  page,
  desk,
}) => {
  const { button, link, field } = controls(page);
  await desk.app`insert into events (at,source,actor_kind,actor_id,action,outcome,ingest_key)
 select now()-n*interval '1 minute','app','user','sample','export','success','sample-'||n from generate_series(1,5) n`;
  await page.goto(desk.origin + '/hunts');
  await button('Refresh').click();
  const choose = field('Rule');
  await choose.selectOption('draft');
  const days = field('Days back');
  const start = button('Start hunt');
  await days.fill('93');
  await start.click();
  await expect(page.getByText(/whole number of days/)).toBeVisible();
  await days.fill('2');
  await field('Draft rule').fill('a');
  await start.click();
  await expect(page.getByText(/draft is not JSON/)).toBeVisible();
  await field('Draft rule').fill('[]');
  await start.click();
  await expect(page.getByText(/draft must be/)).toBeVisible();
  await choose.selectOption('repeated_exports');
  await start.click();
  await expect(page.getByTestId('hunt-state')).toContainText('Running');
  const url = page.url();
  expect(await runNext({ db: desk.app, signal: new AbortController().signal })).toBe(true);
  await expect(page.getByTestId('hunt-state')).toContainText('Done', { timeout: 9500 });
  await expect(page.getByRole('list', { name: 'Matches' })).toContainText('sample');
  await button('Show sample events').click();
  await expect(page.getByRole('table', { name: 'Sample events' }).getByRole('row')).toHaveCount(6);
  await fits(page);
  expect((await desk.app`select id from cases`).length).toBe(0);
  await button('Open a case').click();
  await expect(link('Back to cases')).toBeVisible();
  const id = page.url();
  await page.goBack();
  await expect(page).toHaveURL(url);
  await link('Its case').click();
  await expect(page).toHaveURL(id);
  await page.goBack();
  await link('All hunts').click();
  await page.getByTestId('hunt').getByRole('link').click();
  await expect(page).toHaveURL(url);
  await page.reload();
  await expect(link('Its case')).toBeVisible();
  expect((await desk.app`select id from cases`).length).toBe(1);
});

test('inspect job timing, results and queued work across two pages', async ({ page, desk }) => {
  const { button } = controls(page);
  await page.goto(desk.origin + '/jobs');
  await expect(page.getByText('No jobs have been scheduled yet.')).toBeVisible();
  await seedActivityJobs(desk.app);
  await button('Refresh').click();
  await expect(page.getByLabel('Oldest due jobs')).toBeVisible();
  const rows = page.getByRole('list', { name: 'Jobs', exact: true });
  for (const [filter, content] of [
    ['Failed', 'Stored query failed.'],
    ['Claimed', 'Refresh identity baselines'],
    ['Queued', 'Evaluate activity'],
    ['Done', 'Refresh identity baselines'],
  ] as const) {
    await button(filter).click();
    await expect(button(filter)).toHaveAttribute('aria-pressed', 'true');
    await expect(rows).toContainText(content);
  }
  await button('Next page').click();
  await expect(rows.getByRole('listitem')).toHaveCount(1);
  await button('Previous page').click();
  await expect(rows.getByRole('listitem')).toHaveCount(25);
  await button('All states').click();
  await expect(rows).toContainText('Run an activity query');
  await fits(page);
});

test('find an identity and follow case activity without putting external IDs in a URL', async ({
  page,
  desk,
}) => {
  const { button, link, field, text } = controls(page);
  await page.goto(desk.origin + '/identity');
  await link('Browse identities').click();
  await expect(text('No identities recorded yet.')).toBeVisible();
  const id = await seedCase(desk.app, 'Account review');
  await invoke(
    {
      db: desk.app,
      actor: { kind: 'account', id: desk.accountId, scopes: ['admin'] },
      now: () => new Date(),
    },
    'identities.upsert',
    {
      identities: [
        {
          kind: 'user',
          external_id: 'do-not-forward',
          display_name: 'Sample reviewer',
          team_admin: true,
          role: 'Reviewer',
        },
      ],
    }
  );
  await button('Refresh').click();
  await expect(text('Sample reviewer')).toBeVisible();
  await field('Name or external ID').fill('Reviewer');
  await field('Identity type').selectOption('user');
  await field('Team admin').selectOption('no');
  await field('Sort by').selectOption('risk');
  await button('Search').click();
  await expect(text('No identities match these filters.')).toBeVisible();
  await field('Team admin').selectOption('yes');
  await button('Search').click();
  await expect(text('Sample reviewer')).toBeVisible();
  await button('Reset').click();
  await expect(field('Name or external ID')).toHaveValue('');
  await page.getByRole('button', { name: /do-not-forward/ }).click();
  await expect(page).toHaveURL(desk.origin + '/identity');
  await expect(text('Application access')).toBeVisible();
  await page.reload();
  await expect(text('Sample reviewer')).toBeVisible();
  await button('Refresh').click();
  await fits(page);
  await link('All identities').click();
  await page.goto(desk.origin + '/alerts');
  await field('State').selectOption('closed');
  await expect(text('No alert matches these filters.')).toBeVisible();
  await field('Severity').selectOption('high');
  await field('State').selectOption('new');
  await button('Refresh').click();
  await link('Open case').click();
  await expect(page).toHaveURL(desk.origin + '/cases/' + id);
  await text('Evidence').click();
  await button('Assign to me').click();
  await button('Unassign me').click();
  await button('Assign to me').click();
  await field('Severity').selectOption('medium');
  await button('Save severity').click();
  await expect(button('Save severity')).toBeDisabled();
  await field('New note').fill('Reviewed the account changes');
  await button('Add note').click();
  await expect(page.getByRole('list', { name: 'Notes', exact: true })).toContainText(
    'Reviewed the account changes'
  );
  await button('Close case').click();
  await button('Reopen case').click();
  await expect(button('Close case')).toBeVisible();
  await page.reload();
  await expect(field('Severity')).toHaveValue('medium');
  await link('Back to cases').click();
  await field('Status').selectOption('open');
  await field('Severity').selectOption('medium');
  await page.getByLabel('Assigned to me').check();
  await button('Refresh').click();
  await link('Account review').click();
  await expect(page).toHaveURL(desk.origin + '/cases/' + id);
  await fits(page);
});

test('create a reference list, revise its description, replace and retire an entry', async ({
  page,
  desk,
}) => {
  const { button, field, text } = controls(page);
  await page.goto(desk.origin + '/lists');
  await button('New list').click();
  await button('Cancel').click();
  await button('New list').click();
  await field('List name').fill('Incorrect input');
  await expect(button('Create list')).toBeDisabled();
  await field('List name').fill('review_group');
  await field('Value type').selectOption('string');
  await field('Description (optional)').fill('Temporary review');
  await button('Create list').click();
  await expect(text('List created.')).toBeVisible();
  await field('Reference list').selectOption('review_group');
  await button('Edit description').click();
  await button('Cancel edit').click();
  await button('Edit description').click();
  await field('Description').fill('Reviewed accounts');
  await button('Save description').click();
  await expect(text('Reviewed accounts')).toBeVisible();
  const v = field('Value'),
    save = button('Save entry');
  await v.fill('example-user');
  const expiry = field('Expires (optional)');
  await expiry.fill('2001-01-01T12:00');
  await expect(save).toBeDisabled();
  await expiry.fill('2099-01-01T12:00');
  await field('Reason (optional)').fill('Account review');
  await save.click();
  await expect(text('Entry added.')).toBeVisible();
  await v.fill('example-user');
  await field('Reason (optional)').fill('Verified by owner');
  await save.click();
  await expect(text('Entry updated.')).toBeVisible();
  await button('Refresh').click();
  await page.reload();
  await field('Reference list').selectOption('review_group');
  await expect(text('Verified by owner')).toBeVisible();
  await button('Remove example-user').click();
  await button('Keep').click();
  await fits(page);
  await button('Remove example-user').click();
  await button('Confirm removal').click();
  await expect(text('Entry removed.')).toBeVisible();
  await expect(text('Verified by owner')).toHaveCount(0);
  await button('New list').click();
  await field('List name').fill('review_group');
  await expect(button('Create list')).toBeDisabled();
});

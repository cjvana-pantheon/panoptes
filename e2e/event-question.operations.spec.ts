import type { Page } from '@playwright/test';
import { expect, test } from './desk.js';

function controls(page: Page) {
  const panel = page.getByRole('region', { name: 'Hunt', exact: true });
  const button = (name: string) => panel.getByRole('button', { name, exact: true });
  const field = (name: string) =>
    ['Action', 'Actor kind', 'Outcome', 'Time bucket'].includes(name)
      ? panel.getByRole('combobox', { name, exact: true })
      : name === 'Source'
        ? panel.getByRole('textbox', { name, exact: true })
        : panel.getByLabel(name, { exact: true });
  const calls: string[] = [];
  page.on('request', (request) => {
    if (request.url().endsWith('/capabilities/events.hunt')) calls.push(request.postData() ?? '');
  });
  return {
    panel,
    button,
    field,
    calls,
    question: field('Describe the events to count'),
    failed: button('Failed sign-ins by country'),
    exports: button('Exports by actor'),
    apply: button('Apply filters'),
    run: button('Run hunt'),
    query: panel.getByTestId('hunt-query'),
    table: panel.getByRole('table', { name: 'Hunt results' }),
  };
}
async function checkWidth(page: Page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
    true
  );
}

test('draft and edit both examples, then run only when explicitly requested', async ({
  page,
  desk,
}) => {
  await desk.app`insert into events(ingest_key,at,source,action,outcome,actor_kind,actor_id,country)
    values ('first',now()-interval '2 hours','sample','sign_in_failed','failure','user','reader','US'),
           ('second',now()-interval '1 hour','sample','sign_in_failed','failure','user','reader','US'),
           ('third',now()-interval '2 days','sample','sign_in_failed','failure','user','reader','GB'),
           ('fourth',now()-interval '5 days','sample','export','success','user','editor','CA')`;
  const c = controls(page);
  await page.goto(desk.origin + '/events');
  await page.getByRole('button', { name: 'Hunt', exact: true }).click();
  await expect(c.question).toHaveValue('');
  await c.failed.click();
  await expect(c.question).toHaveValue('Show failed sign-ins by country in the last 24 hours');
  await expect(c.question).toBeFocused();
  await expect(c.field('Action')).toHaveValue('');
  await c.question.press('Enter');
  await expect(c.panel.getByRole('status')).toContainText('Filters applied.');
  await expect(c.field('Action')).toHaveValue('sign_in_failed');
  await expect(c.field('Outcome')).toHaveValue('failure');
  await expect(c.field('Country')).toBeChecked();
  await expect(c.panel.getByRole('checkbox', { name: 'Action', exact: true })).not.toBeChecked();
  const since = await c.field('From').inputValue();
  const until = await c.field('Until').inputValue();
  expect(
    await page.evaluate(([from, to]) => Date.parse(to) - Date.parse(from), [since, until] as const)
  ).toEqual(86400000);
  await expect(c.query).toHaveCount(0);
  expect(c.calls).toHaveLength(0);
  await checkWidth(page);
  await c.run.click();
  await expect(c.query).toContainText('sign_in_failed');
  await expect(c.table.getByRole('cell', { name: 'US' })).toBeVisible();
  await expect(c.table.getByRole('cell', { name: '2', exact: true })).toBeVisible();
  await expect(c.table).not.toContainText('GB');
  expect(JSON.parse(c.calls[0] ?? '{}')).toMatchObject({
    where: { action: ['sign_in_failed'], outcome: ['failure'] },
    group_by: ['country'],
  });
  await c.question.fill('Count exports by actor in the last 7 days');
  await c.question.press('End');
  await c.question.press('Shift+Enter');
  await expect(c.question).toHaveValue('Count exports by actor in the last 7 days\n');
  await expect(c.query).toContainText('sign_in_failed');
  await c.question.fill('Count exports by country and actor in the last 7 days');
  await c.apply.click();
  await expect(c.question).toHaveAccessibleErrorMessage(/Group by one field/);
  await expect(c.query).toContainText('sign_in_failed');
  await expect(c.field('Action')).toHaveValue('sign_in_failed');
  expect(c.calls).toHaveLength(1);
  await c.exports.click();
  await expect(c.question).toHaveValue('Count exports by actor in the last 7 days');
  await c.apply.click();
  await expect(c.query).toHaveCount(0);
  await expect(c.field('Action')).toHaveValue('export');
  await expect(c.field('Outcome')).toHaveValue('');
  await expect(c.field('Actor id')).toBeChecked();
  await expect(c.field('Country')).not.toBeChecked();
  await c.field('Country').check();
  await c.field('Outcome').selectOption('success');
  await expect(c.panel.getByText(/Filters applied/)).toHaveCount(0);
  expect(c.calls).toHaveLength(1);
  await c.run.click();
  await expect(c.table).toContainText('editor');
  await expect(c.table).toContainText('CA');
  expect(JSON.parse(c.calls[1] ?? '{}')).toMatchObject({
    where: { action: ['export'], outcome: ['success'] },
    group_by: ['actor_id', 'country'],
  });
  expect(c.calls).toHaveLength(2);
  expect(c.calls.join('')).not.toMatch(/Show failed|Count exports|question/);
  await checkWidth(page);
  await page.reload();
  await expect(c.question).toHaveValue('');
  await expect(c.field('Action')).toHaveValue('');
  await expect(c.query).toHaveCount(0);
  expect(c.calls).toHaveLength(2);
});

test('preserve an edited draft on refusal and keep search independent', async ({ page, desk }) => {
  const c = controls(page);
  await page.goto(desk.origin + '/events');
  await page.getByRole('button', { name: 'Hunt', exact: true }).click();
  await c.apply.click();
  await expect(c.panel.getByRole('alert')).toContainText('Enter a question');
  await expect(c.question).toHaveAttribute('aria-invalid', 'true');
  await c.field('Action').selectOption('read');
  await c.field('Source').fill('sample');
  await c.field('Actor kind').selectOption('user');
  await c.field('Most rows').fill('8');
  for (const [text, reason] of [
    ['Show events by title in the last 3 hours', 'Group by one field'],
    ['Count exports by actor and country in the last 2 days', 'Group by one field'],
    ['Count exports by actor in the last 0 hours', '92 days'],
    ['Count exports by actor in the last 93 days', '92 days'],
    ['Count exports by actor in the last 7 days with notes', 'Use one event type'],
  ] as const) {
    await c.question.fill(text);
    await c.apply.click();
    await expect(c.panel.getByRole('alert')).toContainText(reason);
    await expect(c.question).toBeFocused();
    await expect(c.field('Action')).toHaveValue('read');
  }
  await c.question.fill('Count denied exports by hour in the last 3 days');
  await c.apply.click();
  await expect(c.question).toHaveAttribute('aria-invalid', 'false');
  await expect(c.panel.getByRole('alert')).toHaveCount(0);
  await expect(c.field('Time bucket')).toHaveValue('hour');
  await expect(c.field('Outcome')).toHaveValue('denied');
  await expect(c.field('Source')).toHaveValue('sample');
  await expect(c.field('Actor kind')).toHaveValue('user');
  await expect(c.field('Most rows')).toHaveValue('8');
  await page.getByRole('button', { name: 'Event log', exact: true }).click();
  const search = page.getByRole('region', { name: 'Search events' });
  await search.getByLabel('Action', { exact: true }).selectOption('bulk_read');
  await search.getByRole('button', { name: 'Search', exact: true }).click();
  await expect(search.getByText('No event matches this search.')).toBeVisible();
  await search.getByRole('button', { name: 'Clear' }).click();
  await expect(search.getByLabel('Action', { exact: true })).toHaveValue('');
  await page.getByRole('button', { name: 'Hunt', exact: true }).click();
  await expect(c.field('Action')).toHaveValue('export');
  expect(c.calls).toHaveLength(0);
  await c.run.click();
  await expect(c.table).toContainText('No event passed these filters');
  expect(JSON.parse(c.calls[0] ?? '{}')).toMatchObject({
    where: { action: ['export'], actor_kind: ['user'], outcome: ['denied'], source: ['sample'] },
    bucket: 'hour',
    group_by: [],
    limit: 8,
  });
  expect(c.calls).toHaveLength(1);
  await checkWidth(page);
});

test('a member can recover from a failed run without submitting the question', async ({
  page,
  desk,
}) => {
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  const c = controls(page);
  await page.goto(desk.origin + '/events');
  await page.getByRole('button', { name: 'Hunt', exact: true }).click();
  await expect(c.question).toBeVisible();
  const path = '**/capabilities/events.hunt';
  const release = Promise.withResolvers<void>();
  await page.route(path, async (route) => {
    await release.promise;
    await route.abort();
  });
  try {
    await c.run.click();
    await expect(c.button('Running...')).toBeDisabled();
    await expect(c.question).toBeDisabled();
    await expect(c.apply).toBeDisabled();
    await expect(c.failed).toBeDisabled();
    await expect(c.exports).toBeDisabled();
  } finally {
    release.resolve();
  }
  await expect(c.panel.getByRole('alert')).toContainText(/The request failed/);
  await page.unroute(path);
  await c.exports.click();
  await c.apply.click();
  await expect(c.panel.getByRole('alert')).toHaveCount(0);
  expect(c.calls).toHaveLength(1);
  await c.run.click();
  await expect(c.query).toBeVisible();
  expect(c.calls).toHaveLength(2);
  await checkWidth(page);
});

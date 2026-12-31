import type { Locator, Page } from '@playwright/test';
import { z } from 'zod';
import { runNext } from '../apps/worker/src/loop.js';
import { expect, test } from './desk.js';

function controls(scope: Page | Locator) {
  return {
    button: (name: string) => scope.getByRole('button', { name, exact: true }),
    field: (name: string) => scope.getByLabel(name, { exact: true }),
    text: (value: string) => scope.getByText(value, { exact: true }),
    alert: scope.getByRole('alert'),
  };
}

async function interrupt(page: Page, capability: string) {
  await page.route('**/capabilities/' + capability, (route) => route.abort(), { times: 1 });
}

async function fits(page: Page) {
  await expect
    .poll(() => page.evaluate(() => document.documentElement.scrollWidth - innerWidth))
    .toBeLessThanOrEqual(1);
}

async function inspectTable(table: Locator) {
  await expect(table).toBeVisible();
  const frame = table.locator('..');
  if ((await frame.getAttribute('role')) === 'region') {
    await frame.focus();
    await frame.press('ArrowRight');
    await expect.poll(() => frame.evaluate((el) => el.scrollLeft)).toBeGreaterThan(0);
    await frame.press('ArrowLeft');
  } else {
    expect(await frame.evaluate((el) => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
  }
}

test('page through the log, correct a stored address filter and open an actor', async ({
  page,
  desk,
}) => {
  await desk.app`insert into events(ingest_key,at,source,actor_kind,actor_id,action,outcome,ip)
      select 'entry-'||i, now()-i*interval '1 minute','sample','user','reader-'||i,'read','success',
      '192.0.2.1'::inet + i from generate_series(0,26) x(i)`;
  await desk.app`insert into events(ingest_key,at,source,actor_kind,actor_id,action,outcome,ip)
    values ('other',now(),'sample','admin','reader-0','read','success','192.0.2.1'),
           ('outside',now(),'sample','user','reader-28','read','success','198.51.100.2')`;
  await desk.app`insert into identities(kind, external_id, display_name) values ('user','reader-0','Example reader')`;
  await page.goto(desk.origin + '/events');
  const area = page.getByRole('region', { name: 'Search events' });
  const { button, field } = controls(area);
  const table = area.getByRole('table', { name: 'Events', exact: true });
  const block = field('Address or block');
  await field('Actor kind').selectOption('user');
  await expect(table).toContainText('reader-0');
  // A malformed address stays in the form: it is explained and never sent.
  const sent: string[] = [];
  page.on('request', (request) => {
    if (request.url().includes('/capabilities/events.')) sent.push(request.postData() ?? '');
  });
  await block.fill('invalid');
  await expect(area.getByRole('alert')).toContainText('Enter a valid IPv4 or IPv6 address');
  await expect(block).toHaveAttribute('aria-invalid', 'true');
  await expect(button('Search')).toBeDisabled();
  await block.press('Enter');
  // The totals keep the last search when their request fails, and can be read again.
  await page.route('**/capabilities/events.volume', (route) => route.abort(), { times: 1 });
  await block.fill('192.0.2.0/24');
  await block.press('Enter');
  await button('Retry totals').click();
  await expect(area.locator('.volume-totals > strong')).toHaveText('27');
  expect(sent.some((body) => body.includes('192.0.2.0/24'))).toBe(true);
  expect(sent.filter((body) => body.includes('invalid'))).toEqual([]);
  await expect(table.getByRole('row')).toHaveCount(26);
  await expect(button('User: reader-0')).toBeVisible();
  await inspectTable(table);
  await button('Next page').click();
  await expect(table.getByRole('row')).toHaveCount(3);
  await expect(button('User: reader-26')).toBeVisible();
  await expect(button('Next page')).toBeDisabled();
  await button('Previous page').click();
  await expect(button('User: reader-0')).toBeVisible();
  await expect(button('Previous page')).toBeDisabled();
  await field('Actor kind').selectOption('admin');
  await block.fill('192.0.2.1');
  await button('Search').click();
  await expect(table.getByRole('row')).toHaveCount(2);
  await expect(area.locator('.volume-totals > strong')).toHaveText('1');
  await button('User: reader-0').press('Enter');
  await expect(page).toHaveURL(desk.origin + '/identity');
  await expect(page.getByText('Example reader')).toBeVisible();
  await page.goBack();
  await expect(table).toBeVisible();
  await fits(page);
});

test('drag the volume selection and release without applying a filter', async ({ page, desk }) => {
  await desk.app`insert into events(ingest_key,at,source,actor_kind,action,outcome)
    values ('first','2026-03-01 12:00Z','sample','system','read','success'),
           ('last','2026-03-01 12:03Z','sample','system','read','denied')`;
  await page.emulateMedia({ forcedColors: 'active' });
  await page.goto(desk.origin + '/events');
  const slider = page.getByRole('slider', { name: 'Event interval' });
  await expect(slider).toHaveAttribute('aria-valuemax', '4');
  await slider.scrollIntoViewIfNeeded();
  const box = await slider.boundingBox();
  if (!box) throw new Error('Missing chart');
  const point = (fraction: number) =>
    page.mouse.move(box.x + box.width * fraction, box.y + box.height / 2);
  await point(0.1);
  await page.mouse.down();
  try {
    await expect(slider).toBeFocused();
    await expect(slider).toHaveAttribute('aria-valuenow', '1');
    await point(0.4);
    await expect(slider).toHaveAttribute('aria-valuenow', '2');
    await expect(slider).toHaveAttribute('aria-valuetext', /0 successful, 0 failed, 0 denied/);
    await point(0.9);
    await expect(slider).toHaveAttribute('aria-valuetext', /1 denied/);
  } finally {
    await page.mouse.up();
  }
  await point(0.1);
  await expect(slider).toHaveAttribute('aria-valuenow', '4');
  await page.emulateMedia({ forcedColors: 'none' });
  await slider.press('ArrowLeft');
  await expect(slider).toHaveAttribute('aria-valuenow', '3');
  await expect(
    page.getByRole('region', { name: 'Search events' }).getByLabel('From', { exact: true })
  ).toHaveValue('');
  await expect(page.getByRole('row')).toHaveCount(3);
  await fits(page);
});

test('validate a manual count and compare all group fields with the total', async ({
  page,
  desk,
}) => {
  await desk.app`insert into events(ingest_key,at,source,actor_kind,actor_id,action,outcome,asn,ip,country,org_id,project_id,target_kind)
    select 'row-'||i,now()-i*interval '1 minute','sample','user','reader-'||i,'read','success',64496,
      '192.0.2.1','CA',gen_random_uuid(),gen_random_uuid(),'sample_file' from generate_series(1,3) x(i)`;
  await page.goto(desk.origin + '/events');
  await controls(page).button('Hunt').click();
  const area = page.getByRole('region', { name: 'Hunt', exact: true });
  const { button, field, alert } = controls(area);
  const group = (name: string) => area.getByRole('checkbox', { name, exact: true });
  const table = area.getByRole('table', { name: 'Hunt results' });
  const limit = field('Most rows');
  const run = button('Run hunt');
  const from = field('From');
  const start = await from.inputValue();
  await from.fill('');
  await run.click();
  expect(await from.evaluate((input: HTMLInputElement) => input.validity.valueMissing)).toBe(true);
  await from.fill(await field('Until').inputValue());
  await run.click();
  await expect(alert).toContainText('invalid value');
  await from.fill(start);
  await group('Action').uncheck();
  const source = area.getByRole('textbox', { name: 'Source', exact: true });
  await source.fill(' sample ');
  await source.press('Enter');
  await expect(table.getByRole('cell')).toHaveText('3');
  const query = area.getByTestId('hunt-query').locator('pre');
  await expect(query.first()).toContainText('source = any');
  await expect(query.first()).not.toContainText('sample');
  await expect(query.last()).toContainText('sample');
  await expect(query.last()).toContainText('101');
  await group('Source').check();
  await group('Actor id').check();
  await group('Actor kind').check();
  await group('Action').check();
  await expect(group('Outcome')).toBeDisabled();
  await limit.fill('1');
  await run.click();
  await expect(area.getByText(/More rows than the 1 asked/)).toBeVisible();
  await expect(table.getByRole('columnheader')).toHaveText([
    'Action',
    'Actor kind',
    'Actor id',
    'Source',
    'Events',
  ]);
  await expect(table).toContainText('reader-1');
  await inspectTable(table);
  for (const name of ['Action', 'Actor kind', 'Actor id', 'Source']) await group(name).uncheck();
  for (const name of ['Network', 'Asn', 'Outcome', 'Country']) await group(name).check();
  await limit.fill('500');
  await run.click();
  await expect(table).toContainText('192.0.2.0/24');
  await expect(table.getByRole('cell')).toHaveText(['success', 'CA', '64496', '192.0.2.0/24', '3']);
  await expect(area.getByText(/More rows than/)).toHaveCount(0);
  for (const name of ['Outcome', 'Country', 'Asn', 'Network']) await group(name).uncheck();
  await group('Target kind').check();
  await group('Project id').check();
  await group('Org id').check();
  await field('Time bucket').selectOption('minute');
  await run.click();
  await expect(table.getByRole('columnheader')).toHaveText([
    'Org id',
    'Project id',
    'Target kind',
    'From',
    'Events',
  ]);
  await expect(table.getByRole('row')).toHaveCount(4);
  await expect(table.getByText('sample_file', { exact: true })).toHaveCount(3);
  await inspectTable(table);
  await fits(page);
});

test.describe('saved event views', () => {
  test.use({ timezoneId: 'America/Denver' });

  for (const kind of ['hunt', 'search'] as const) {
    const hunt = kind === 'hunt';
    const library = hunt ? 'Saved hunts' : 'Saved searches';
    const save = hunt ? 'Save hunt' : 'Save search';

    test(
      kind + ' owners can manage, share, revoke and remove a rolling view',
      async ({ page, desk }) => {
        await page.clock.setFixedTime(new Date('2026-02-04T19:00:30Z'));
        await page.goto(desk.origin + '/events');
        const { button } = controls(page);
        if (hunt) await button('Hunt').click();
        const panel = page.getByRole('region', {
          name: hunt ? 'Hunt' : 'Search events',
          exact: true,
        });
        const dialog = page.getByRole('dialog');
        const { field, alert } = controls(dialog);
        const name = field('View name');
        const range = field('Time window');
        const open = (name: RegExp) => dialog.getByRole('button', { name }).click();
        const from = panel.getByLabel('From', { exact: true });
        const until = panel.getByLabel('Until', { exact: true });
        await from.fill('2026-02-01T12:00');
        await until.fill('2026-02-02T12:00');
        await button(save).click();
        await name.fill('Draft');
        await button('Cancel').click();
        await expect(dialog).not.toBeVisible();
        await button(save).click();
        await expect(name).toHaveValue('');
        await name.fill('Fixed dates example');
        await expect(range).toHaveValue('fixed');
        await name.press('Enter');
        await expect(panel.getByText('Saved privately.')).toBeVisible();
        await button(save).click();
        await name.fill('Rolling example');
        await range.selectOption('60');
        await expect(dialog).toContainText('Last hour');
        await interrupt(page, 'views.save');
        await button('Save privately').click();
        await expect(alert).toContainText('The request failed');
        await expect(name).toHaveValue('Rolling example');
        await button('Save privately').click();
        await expect(panel.getByText('Saved privately.')).toBeVisible();
        await page.clock.setFixedTime(new Date('2026-02-04T19:07:30Z'));
        await button(library).click();
        await open(/^Rolling example/);
        await button('Load filters').click();
        await expect(from).toHaveValue('2026-02-04T11:08');
        await expect(until).toHaveValue('2026-02-04T12:08');
        await button(library).click();
        await open(/^Fixed dates example/);
        await button('Load filters').click();
        await expect(from).toHaveValue('2026-02-01T12:00');
        await expect(until).toHaveValue('2026-02-02T12:00');
        await button(library).click();
        await open(/^Rolling example/);
        await button('Rename').click();
        await name.fill('Fixed dates example');
        await button('Save name').click();
        await expect(alert).toContainText('That name is taken');
        await button('Cancel').click();
        await button('Rename').click();
        await name.fill('Shared counts');
        await name.press('Enter');
        await expect(dialog).toContainText('View renamed.');
        await button('Share with team').click();
        await button('Cancel').click();
        await expect(dialog.getByText('Private', { exact: true })).toBeVisible();
        await button('Share with team').click();
        await button('Share read-only').click();
        await expect(dialog).toContainText('Team access granted.');
        await button('Remove team access').click();
        await button('Cancel').click();
        await expect(dialog).toContainText('Shared with team');
        await button('Remove team access').click();
        await button('Make private').click();
        await expect(dialog).toContainText('Team access removed.');
        await button('Delete').click();
        await button('Cancel').click();
        await button('Close').click();
        await page.reload();
        await button(library).click();
        await open(/^Shared counts/);
        await expect(dialog.getByText('Private', { exact: true })).toBeVisible();
        await button('Delete').click();
        await button('Delete permanently').click();
        await expect(panel.getByText('View deleted.')).toBeVisible();
        expect(await desk.app`select name, shared from saved_event_views`).toEqual([
          { name: 'Fixed dates example', shared: false },
        ]);
        await fits(page);
      }
    );

    test(
      kind + ' readers keep a private copy after a change of owner role',
      async ({ page, desk }) => {
        const [owner] = await desk.app<
          { id: string }[]
        >`insert into accounts(role,email,display_name)
        values ('admin','reviewer@example.test','Review owner') returning id`;
        if (!owner) throw new Error('Missing fixture owner');
        const common = {
          action: 'read',
          actorKind: 'user',
          source: 'sample',
          window: { type: 'relative', minutes: 60 },
        };
        const definition = hunt
          ? {
              ...common,
              kind: 'hunt',
              outcome: 'success',
              bucket: 'day',
              limit: 13,
              groups: ['country'],
            }
          : { ...common, kind: 'search', actorId: 'reader', address: '' };
        await desk.app`insert into saved_event_views(owner_account_id,name,shared,definition)
        values(${owner.id},'Team view',true,${desk.app.json(definition)})`;
        await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
        await page.goto(desk.origin + '/events');
        const { button } = controls(page);
        if (hunt) await button('Hunt').click();
        const dialog = page.getByRole('dialog');
        const panel = page.getByRole('region', {
          name: hunt ? 'Hunt' : 'Search events',
          exact: true,
        });
        const source = panel.getByRole('textbox', { name: 'Source', exact: true });
        const open = async () => {
          await button(library).click();
          await dialog.getByRole('button', { name: /^Team view/ }).click();
          await expect(dialog).toContainText('Shared read-only');
        };
        await open();
        await expect(button('Rename')).toHaveCount(0);
        await button('Load filters').click();
        await expect(source).toHaveValue('sample');
        await button(save).click();
        await dialog.getByLabel('View name').fill('Owned copy');
        await button('Save privately').click();
        await expect(panel.getByText('Saved privately.')).toBeVisible();
        await source.fill('edited');
        await open();
        await desk.owner`update accounts set role='member' where id=${owner.id}`;
        await button('Load filters').click();
        await expect(dialog.getByRole('alert')).toContainText('no longer available');
        await button('Refresh list').click();
        await expect(dialog.getByRole('listitem')).toHaveCount(1);
        await expect(dialog).not.toContainText('Team view');
        await button('Close').click();
        await expect(source).toHaveValue('edited');
        await button(library).click();
        await dialog.getByRole('button', { name: /^Owned copy/ }).click();
        await expect(button('Share with team')).toHaveCount(0);
        await button('Load filters').click();
        await expect(source).toHaveValue('sample');
      }
    );
  }
});

test('browse saved hunts and reopen a changed preview without running it', async ({
  page,
  desk,
}) => {
  const definition = {
    kind: 'hunt',
    action: 'read',
    actorKind: '',
    source: 'sample',
    outcome: '',
    groups: ['source'],
    bucket: 'hour',
    limit: 12,
    window: { type: 'relative', minutes: 60 },
  };
  await desk.app`insert into saved_event_views(owner_account_id,name,definition,updated_at)
    select ${desk.accountId}, 'Example '||i,${desk.app.json(definition)},now()-i*interval '1 minute' from generate_series(1,8) x(i)`;
  let runs = 0;
  page.on('request', (req) => {
    if (req.url().endsWith('/capabilities/events.hunt')) runs++;
  });
  await page.goto(desk.origin + '/events');
  const { button } = controls(page);
  await button('Hunt').click();
  const dialog = page.getByRole('dialog');
  const { field, alert } = controls(dialog);
  const items = dialog.getByRole('listitem');
  const open = (name: RegExp) => dialog.getByRole('button', { name }).click();
  const filter = field('Filter by name');
  await button('Saved hunts').click();
  await expect(items).toHaveCount(6);
  await page.keyboard.press('Escape');
  await expect(button('Saved hunts')).toBeFocused();
  await interrupt(page, 'views.list');
  await button('Saved hunts').click();
  await expect(alert).toContainText('The request failed');
  await button('Refresh list').click();
  await filter.fill('absent');
  await button('Find').click();
  await expect(dialog).toContainText('No saved views match');
  await button('Reset').click();
  await expect(items).toHaveCount(6);
  await filter.fill(' example ');
  await filter.press('Enter');
  await expect(filter).toHaveValue('example');
  await button('Next page').click();
  await expect(items).toHaveCount(2);
  await open(/^Example 8/);
  await button('Back to list').click();
  await expect(filter).toHaveValue('example');
  await expect(items).toHaveCount(2);
  await button('Previous page').click();
  await open(/^Example 1/);
  await expect(button('Load filters')).toBeEnabled();
  await desk.app`update saved_event_views set name='Revised example',revision=revision+1 where name='Example 1'`;
  await button('Load filters').click();
  await expect(alert).toContainText('The view changed');
  await button('Refresh list').click();
  await open(/^Revised example/);
  await button('Load filters').click();
  await expect(controls(page).field('Most rows')).toHaveValue('12');
  await expect(page.getByRole('checkbox', { name: 'Source' })).toBeChecked();
  expect(runs).toBe(0);
  await fits(page);
});

test('retry historical reviews and page to an older review with partial results', async ({
  page,
  desk,
}) => {
  await desk.app`insert into hunts(state,started_by_kind,since,until,document,result,created_at,finished_at)
    select 'done','system',now()-interval '2 days',now()-interval '1 day',jsonb_build_object('title','Review '||i),
    case when i=26 then '{"events_read":20000,"row_cap_hit":true,"events_without_address_data":2}'::jsonb
    else '{"events_read":0}'::jsonb end,now()-i*interval '1 minute',now() from generate_series(1,26) x(i)`;
  const { button, field } = controls(page);
  const setup = page.getByRole('region', { name: 'Start a hunt' });
  const history = page.getByRole('region', { name: 'Recent hunts' });
  const rows = page.getByTestId('hunt');
  await interrupt(page, 'hunts.list');
  await interrupt(page, 'detections.list');
  await page.goto(desk.origin + '/hunts');
  await expect(history.getByRole('alert')).toContainText('The request failed');
  await expect(setup.getByRole('alert')).toContainText('The request failed');
  await expect(button('Retry rules')).toBeVisible();
  await expect(button('Start hunt')).toBeDisabled();
  await field('Days back').fill('9');
  await button('Refresh').click();
  await expect(rows).toHaveCount(25);
  await expect(field('Rule')).not.toHaveValue('');
  await expect(field('Days back')).toHaveValue('9');
  await expect(page.getByRole('alert')).toHaveCount(0);
  await expect(button('Retry rules')).toHaveCount(0);
  await expect(button('Start hunt')).toBeEnabled();
  await button('Next page').click();
  await expect(rows).toHaveCount(1);
  await expect(rows).toContainText('Review 26');
  await expect(button('Next page')).toBeDisabled();
  await button('Previous page').click();
  await expect(rows).toHaveCount(25);
  await expect(rows.first()).toContainText('Review 1');
  await expect(button('Previous page')).toBeDisabled();
  await button('Next page').click();
  await rows.getByRole('link', { name: 'Review 26' }).click();
  const bounds = page.getByRole('list', { name: 'What this hunt read' });
  await expect(bounds).toContainText('Stopped at the row cap');
  await expect(bounds).toContainText('2 events this rule reads had no address data');
  await expect(page.getByText('No matches in the events checked.')).toBeVisible();
  await expect(button('Open a case')).toHaveCount(0);
  await fits(page);
});

test('retry a draft review and follow a case opened from another tab', async ({ page, desk }) => {
  const [rule] = await desk.app<
    { document: string }[]
  >`select v.document::text as document from detection_versions v
    join detections d on d.id=v.detection_id and d.version=v.version where d.key='repeated_exports'`;
  if (!rule) throw new Error('Missing built-in review fixture');
  await desk.app`insert into events(ingest_key,source,at,actor_kind,actor_id,action,outcome,target_id,ip)
    select 'past-'||i,'sample',now()-i*interval '1 minute','user','sample-reviewer','export','success',
    repeat('sample',40)||i,'192.0.2.10' from generate_series(1,5) x(i)`;
  const { button, field, alert } = controls(page);
  await page.goto(desk.origin + '/hunts');
  await expect(button('Start hunt')).toBeEnabled();
  await field('Rule').selectOption('draft');
  await field('Draft rule').fill('{}');
  await button('Start hunt').click();
  await expect(alert).toContainText('not a valid rule');
  await field('Draft rule').fill(rule.document);
  await interrupt(page, 'hunts.start');
  await button('Start hunt').click();
  await expect(alert).toContainText('The request failed');
  await expect(field('Draft rule')).toHaveValue(rule.document);
  await button('Start hunt').click();
  await expect(page.getByTestId('hunt-state')).toContainText('Running');
  await expect(controls(page).text('Draft')).toBeVisible();
  expect(await runNext({ db: desk.app, signal: new AbortController().signal })).toBe(true);
  await expect(page.getByTestId('hunt-state')).toContainText('Done', { timeout: 10000 });
  await interrupt(page, 'hunts.get');
  await button('Show sample events').click();
  await expect(alert).toContainText('The request failed');
  await button('Show sample events').click();
  const table = page.getByRole('table', { name: 'Sample events' });
  await expect(table.getByRole('row')).toHaveCount(6);
  const wrapper = table.locator('..');
  await wrapper.scrollIntoViewIfNeeded();
  expect(await wrapper.evaluate((el) => el.scrollWidth > el.clientWidth)).toBe(true);
  await wrapper.hover();
  await page.mouse.wheel(1800, 0);
  await expect.poll(() => wrapper.evaluate((el) => el.scrollLeft)).toBeGreaterThan(0);
  await page.mouse.wheel(-1800, 0);
  await expect.poll(() => wrapper.evaluate((el) => el.scrollLeft)).toBe(0);
  await fits(page);
  expect(await desk.app`select id from cases`).toHaveLength(0);
  const second = await page.context().newPage();
  let caseUrl: string;
  try {
    await second.goto(page.url());
    await controls(second).button('Open a case').click();
    await expect(second.getByRole('link', { name: 'Back to cases' })).toBeVisible();
    caseUrl = second.url();
  } finally {
    await second.close();
  }
  await button('Open a case').click();
  await expect(alert).toContainText('This changed while you were working');
  await page.reload();
  await expect(button('Open a case')).toHaveCount(0);
  await page.getByRole('link', { name: 'Its case' }).click();
  await expect(page).toHaveURL(caseUrl);
  expect(await desk.app`select id from cases`).toHaveLength(1);
});

test('retry each list edit from its retained fields and submit with Enter', async ({
  page,
  desk,
}) => {
  const { button, field, alert, text } = controls(page);
  await page.goto(desk.origin + '/lists');
  await button('New list').click();
  await field('List name').fill('sample_labels');
  const initial = field('Description (optional)');
  await initial.fill('Sample labels');
  await expect(button('Create list')).toBeEnabled();
  await interrupt(page, 'lists.save');
  await initial.press('Enter');
  await expect(alert).toContainText('The request failed');
  await expect(field('List name')).toHaveValue('sample_labels');
  await initial.press('Enter');
  await expect(field('Reference list')).toHaveValue('sample_labels');
  await button('Edit description').click();
  const description = field('Description');
  await description.fill('Current labels');
  await interrupt(page, 'lists.save');
  await description.press('Enter');
  await expect(alert).toContainText('The request failed');
  await expect(description).toHaveValue('Current labels');
  await description.press('Enter');
  await expect(text('Current labels')).toBeVisible();
  const value = field('Value');
  const reason = field('Reason (optional)');
  await value.fill('weekly');
  await reason.fill('Reviewed');
  await expect(button('Save entry')).toBeEnabled();
  await interrupt(page, 'lists.add_entries');
  await reason.press('Enter');
  await expect(alert).toContainText('The request failed');
  await expect(value).toHaveValue('weekly');
  await expect(reason).toHaveValue('Reviewed');
  await reason.press('Enter');
  await expect(text('Entry added.')).toBeVisible();
  await expect(text('Reviewed')).toBeVisible();
  await button('Remove weekly').click();
  await interrupt(page, 'lists.remove_entries');
  await button('Confirm removal').click();
  await expect(alert).toContainText('The request failed');
  await expect(text('weekly')).toBeVisible();
  await button('Confirm removal').click();
  await expect(text('Entry removed.')).toBeVisible();
  await expect(text('No entries on this list.')).toBeVisible();
  await page.reload();
  await field('Reference list').selectOption('sample_labels');
  await expect(text('Current labels')).toBeVisible();
  await expect(text('No entries on this list.')).toBeVisible();
  await fits(page);
});

test('recover an identity search, ignore stale results and select the full internal ID', async ({
  page,
  desk,
}) => {
  const [record] = await desk.app<
    { id: string }[]
  >`insert into identities(kind,external_id,display_name) values
    ('user','sample-reader','Sample reader') returning id`;
  if (!record) throw new Error('Expected a fixture identity');
  const { button, field, alert } = controls(page);
  await interrupt(page, 'identities.search');
  await page.goto(desk.origin + '/identities');
  await expect(alert).toContainText('The request failed');
  await button('Refresh').click();
  await expect(button('User: sample-reader')).toBeVisible();
  const held = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  const complete = Promise.withResolvers<void>();
  await page.route(
    '**/capabilities/identities.search',
    async (route) => {
      const response = await route.fetch();
      held.resolve();
      await release.promise;
      await route.fulfill({ response });
      complete.resolve();
    },
    { times: 1 }
  );
  try {
    await field('Name or external ID').fill('absent');
    await button('Search').click();
    await held.promise;
    await expect(page.getByText('Loading identities...')).toBeVisible();
    await button('Reset').click();
    await expect(button('User: sample-reader')).toBeVisible();
  } finally {
    release.resolve();
  }
  await complete.promise;
  await expect(field('Name or external ID')).toHaveValue('');
  await button('User: sample-reader').click();
  const id = page.getByText(record.id, { exact: true });
  await id.click();
  await expect.poll(() => page.evaluate(() => window.getSelection()?.toString())).toBe(record.id);
  await expect(page).toHaveURL(desk.origin + '/identity');
  await fits(page);
});

test('a member retries a failed rule read without losing an edited draft', async ({
  page,
  desk,
}) => {
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  let historyReads = 0;
  page.on('request', (req) => {
    if (req.url().endsWith('/capabilities/hunts.list')) historyReads++;
  });
  const gate = Promise.withResolvers<void>();
  await page.route(
    '**/capabilities/detections.list',
    async (route) => {
      await gate.promise;
      await route.abort();
    },
    { times: 1 }
  );
  const { button, field, text } = controls(page);
  const rule = field('Rule');
  const draft = field('Draft rule');
  const days = field('Days back');
  const setup = page.getByRole('region', { name: 'Start a hunt' });
  try {
    await page.goto(desk.origin + '/hunts');
    await expect(text('No hunt has been run.')).toBeVisible();
    await expect(rule).toHaveAccessibleDescription('Loading saved rules...');
    await expect(button('Start hunt')).toBeDisabled();
    await expect(button('Refreshing...')).toBeDisabled();
    await days.fill('14');
    await rule.selectOption('draft');
    await draft.fill('{}');
    await expect(button('Start hunt')).toBeEnabled();
  } finally {
    gate.resolve();
  }
  await expect(setup.getByRole('alert')).toContainText('The request failed');
  await expect(rule).toHaveAccessibleDescription('Saved rules are unavailable.');
  await expect(draft).toHaveValue('{}');
  await fits(page);
  await button('Retry rules').press('Enter');
  await expect(rule).toBeFocused();
  await expect(rule.locator('option[value="repeated_exports"]')).toHaveCount(1);
  await expect(button('Retry rules')).toHaveCount(0);
  await expect(setup.getByRole('alert')).toHaveCount(0);
  await expect(rule).toHaveValue('draft');
  await expect(draft).toHaveValue('{}');
  await expect(days).toHaveValue('14');
  expect(historyReads).toBe(1);
  await button('Refresh').click();
  await expect(button('Refresh')).toBeEnabled();
  await expect(rule).toHaveValue('draft');
  await expect(draft).toHaveValue('{}');
  await expect(days).toHaveValue('14');
  expect(historyReads).toBe(2);
  await page.reload();
  await expect(button('Start hunt')).toBeEnabled();
  await expect(days).toHaveValue('30');
  await expect(draft).toHaveCount(0);
});

test('a missing rule cannot silently switch the selection or start a stale review', async ({
  page,
  desk,
}) => {
  const { button, field } = controls(page);
  const rule = field('Rule');
  const days = field('Days back');
  const start = button('Start hunt');
  await page.goto(desk.origin + '/hunts');
  await rule.selectOption('repeated_exports');
  await days.fill('3');
  await button('Refresh').click();
  await expect(button('Refresh')).toBeEnabled();
  await expect(rule).toHaveValue('repeated_exports');
  const gate = Promise.withResolvers<void>();
  await page.route(
    '**/capabilities/detections.list',
    async (route) => {
      const response = await route.fetch();
      const body = z
        .object({ result: z.object({ items: z.array(z.looseObject({ key: z.string() })) }) })
        .parse(await response.json());
      const items = body.result.items.filter((row) => row.key !== 'repeated_exports');
      await gate.promise;
      await route.fulfill({ response, json: { result: { items } } });
    },
    { times: 1 }
  );
  try {
    await button('Refresh').press('Enter');
    await expect(rule).toHaveAccessibleDescription('Loading saved rules...');
    await expect(rule).toHaveValue('');
    await expect(start).toBeDisabled();
    await expect(button('Refreshing...')).toBeDisabled();
    await days.fill('4');
  } finally {
    gate.resolve();
  }
  await expect(rule).toHaveAccessibleDescription(/selected rule is no longer available/);
  await expect(rule).toHaveValue('');
  await expect(start).toBeDisabled();
  await expect(days).toHaveValue('4');
  await fits(page);
  await rule.selectOption('role_then_export');
  await expect(start).toBeEnabled();
  await expect(rule).toHaveAccessibleDescription('');
  await interrupt(page, 'detections.list');
  await button('Refresh').click();
  await expect(button('Retry rules')).toBeVisible();
  await expect(start).toBeDisabled();
  await button('Retry rules').click();
  await expect(rule).toHaveValue('role_then_export');
  await expect(start).toBeEnabled();
  await expect(days).toHaveValue('4');
  expect(await desk.app`select id from hunts`).toHaveLength(0);
});

test('an empty rule library leaves the draft option available', async ({ page, desk }) => {
  await page.route(
    '**/capabilities/detections.list',
    (route) => route.fulfill({ json: { result: { items: [] } } }),
    { times: 1 }
  );
  const { button, field, alert } = controls(page);
  const rule = field('Rule');
  await page.goto(desk.origin + '/hunts');
  await expect(rule).toHaveAccessibleDescription(
    'No saved rules are available. You can use a draft.'
  );
  await expect(alert).toHaveCount(0);
  await expect(button('Start hunt')).toBeDisabled();
  await expect(rule).toHaveValue('');
  await rule.selectOption('draft');
  await field('Draft rule').fill('[]');
  await button('Start hunt').click();
  await expect(alert).toContainText('draft must be a JSON object');
  await fits(page);
  await button('Refresh').click();
  await expect(rule.locator('option[value="repeated_exports"]')).toHaveCount(1);
  await expect(rule).toHaveValue('draft');
  await expect(field('Draft rule')).toHaveValue('[]');
  await rule.selectOption('repeated_exports');
  await expect(alert).toHaveCount(0);
  await expect(field('Draft rule')).toHaveCount(0);
  await expect(button('Start hunt')).toBeEnabled();
  await rule.selectOption('draft');
  await expect(field('Draft rule')).toHaveValue('[]');
});

test('a saved rule keyed draft is distinct from the local draft editor', async ({ page, desk }) => {
  const { button, field, text } = controls(page);
  await page.goto(desk.origin + '/detections');
  const selected = page.getByLabel(/^Application rule/);
  await selected.selectOption('repeated_exports');
  const source = field('Rule JSON');
  await expect(source).toHaveValue(/repeated_exports/);
  const sample = z
    .looseObject({ key: z.string(), title: z.string() })
    .parse(JSON.parse(await source.inputValue()));
  await source.fill(JSON.stringify({ ...sample, key: 'draft', title: 'Stored example' }));
  await button('Test examples').click();
  await expect(text('All examples passed.')).toBeVisible();
  await button('Save a copy').click();
  await expect(selected).toHaveValue('draft');
  await page.goto(desk.origin + '/hunts');
  const rule = field('Rule');
  await rule.selectOption('draft');
  await field('Draft rule').fill('{}');
  await rule.selectOption({ label: 'Stored example' });
  await expect(field('Draft rule')).toHaveCount(0);
  await button('Refresh').click();
  await expect(button('Refresh')).toBeEnabled();
  await expect(rule.locator('option:checked')).toHaveText('Stored example');
  await button('Start hunt').click();
  await expect(text('draft, version 1')).toBeVisible();
  expect(await desk.app`select detection_key,rule_version from hunts`).toEqual([
    { detection_key: 'draft', rule_version: 1 },
  ]);
});

test('distinguish a failed historical review from a successful empty one', async ({
  page,
  desk,
}) => {
  const insert = async (
    state: 'failed' | 'done',
    result: Record<string, string | boolean | number>
  ) => {
    const [row] =
      await desk.app`insert into hunts(state,started_by_kind,since,until,document,result,created_at,finished_at)
    values (${state},'system',now()-interval '1 day',now(),'{"title":"Payment review"}'::jsonb,
    ${desk.app.json(result)},now(),now()) returning id`;
    await page.goto(desk.origin + '/hunts/' + z.guid().parse(row?.id));
    await expect(page.getByTestId('hunt-state')).toContainText(
      state === 'failed' ? 'Failed' : 'Done'
    );
  };
  const empty = page.getByText('Nothing in the range matched.');
  const retry = page.getByText('This hunt failed. Check the rule and try again from All hunts.');
  await insert('failed', { events_read: 0, error: 'not_compilable' });
  await expect(page.getByText(/nothing was read/)).toBeVisible();
  await expect(empty).toHaveCount(0);
  await expect(retry).toBeVisible();
  await page.reload();
  await expect(retry).toBeVisible();
  await insert('failed', { events_read: 0, timed_out: true, error: 'failed' });
  await expect(page.getByText(/Try a shorter time range/)).toBeVisible();
  await expect(empty).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Open a case' })).toHaveCount(0);
  await page.getByRole('link', { name: 'All hunts' }).press('Enter');
  await expect(page.getByTestId('hunt')).toHaveCount(2);
  await insert('done', { events_read: 4 });
  await expect(empty).toBeVisible();
  await expect(retry).toHaveCount(0);
  await fits(page);
});

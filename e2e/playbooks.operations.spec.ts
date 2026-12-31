import { randomUUID } from 'node:crypto';
import {
  invoke,
  evaluateNewEvents,
  processPlaybooks,
  refreshBaselines,
} from '@panoptes/capabilities';
import type { Sql } from '@panoptes/db';
import type { Page } from '@playwright/test';
import { test, expect } from './desk.js';

function button(page: Page, name: string) {
  return page.getByRole('button', { name, exact: true });
}
async function withinPage(page: Page) {
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1
    )
  ).toBe(true);
}
async function makeCase(db: Sql) {
  const id = randomUUID();
  await db`insert into cases(id,title,severity,written_by_kind) values(${id},'Example case','medium','system')`;
  return id;
}
async function activity(db: Sql) {
  const now = new Date();
  await db`update detections set enabled=true,enabled_at=${now}::timestamptz-interval '1 day' where key='role_then_export'`;
  await db`insert into events(source,actor_kind,actor_id,action,outcome,at,ingest_key) values
 ('example-app','user','sample-editor','role_change','success',${now}::timestamptz-interval '15 minutes','example-change'),
 ('example-app','user','sample-editor','export','success',${now}::timestamptz-interval '10 minutes','example-export')`;
  await evaluateNewEvents({ db, now: () => now });
  await processPlaybooks(db, now);
  await refreshBaselines(db, now);
}
async function interruptRead(
  page: Page,
  url: string,
  method: string,
  loading: string,
  retry = 'Refresh'
) {
  const gate = Promise.withResolvers<void>();
  await page.route(
    '**/capabilities/' + method,
    async (route) => {
      await gate.promise;
      await route.abort('failed');
    },
    { times: 1 }
  );
  try {
    await page.goto(url);
    await expect(page.getByText(loading, { exact: true })).toBeVisible();
  } finally {
    gate.resolve();
  }
  await expect(page.getByRole('alert').first()).toBeVisible();
  await button(page, retry).click();
}

test('starts case tasks, handles conflicts and keeps a complete review history', async ({
  page,
  desk,
}) => {
  const id = await makeCase(desk.app);
  await interruptRead(page, desk.origin + '/playbooks', 'playbooks.list', 'Loading playbooks...');
  await expect(page.getByText('No playbook has run yet.')).toBeVisible();
  await expect(page.getByRole('link', { name: '0 of 39 alert rules enabled' })).toBeVisible();
  await withinPage(page);
  await page.getByRole('link', { name: 'Open cases' }).click();
  await expect(page).toHaveURL(desk.origin + '/cases');
  await interruptRead(
    page,
    desk.origin + '/cases/' + id,
    'playbooks.runs',
    'Loading run history...',
    'Refresh tasks'
  );
  const start = button(page, 'Start case review');
  await start.click();
  await expect(page.getByText('Case review started.')).toBeVisible();
  await expect(start).toHaveCount(0);
  const input = page.getByLabel('New task', { exact: true }),
    add = button(page, 'Add task');
  await input.fill('   ');
  await expect(add).toBeDisabled();
  await input.fill('x'.repeat(260));
  await expect(input).toHaveValue('x'.repeat(240));
  await input.fill('Check the example record');
  const pending = Promise.withResolvers<void>();
  await page.route(
    '**/capabilities/playbooks.task_add',
    async (route) => {
      await pending.promise;
      await route.continue();
    },
    { times: 1 }
  );
  try {
    await input.press('Enter');
    await expect(button(page, 'Adding...')).toBeDisabled();
  } finally {
    pending.resolve();
  }
  const checkbox = page.getByRole('checkbox', { name: 'Check the example record' });
  await expect(checkbox).toBeVisible();
  await input.fill('Check the example record');
  await expect(page.getByText('This task is already on the case.')).toBeVisible();
  await expect(add).toBeDisabled();
  await input.clear();
  await checkbox.click();
  await expect(page.getByText('Task completed.')).toBeVisible();
  await expect(checkbox).toBeChecked();
  await page.reload();
  await expect(checkbox).toBeChecked();
  await checkbox.press('Space');
  await expect(page.getByText('Task reopened.')).toBeVisible();
  await expect(checkbox).not.toBeChecked();
  await desk.app`update playbook_tasks set revision=revision+1,done=true where case_id=${id} and title='Check the example record'`;
  await checkbox.click();
  await expect(page.getByText(/The case changed/)).toBeVisible();
  await expect(checkbox).toBeChecked();
  await button(page, 'Refresh tasks').click();
  await expect(page.getByText(/The case changed/)).toHaveCount(0);
  await expect(button(page, 'Prepare response')).toBeVisible();
  await page.getByText('2 steps and context').click();
  await expect(page.getByText('At the time of the run')).toBeVisible();
  await withinPage(page);
  await button(page, 'Close case').click();
  await expect(checkbox).toBeDisabled();
  await expect(add).toHaveCount(0);
  await expect(button(page, 'Prepare response')).toHaveCount(0);
  await button(page, 'Reopen case').click();
  await expect(checkbox).toBeEnabled();
  await expect(input).toBeVisible();
  await expect(desk.app`select id from response_actions`).resolves.toHaveLength(0);
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.reload();
  await expect(checkbox).toBeVisible();
  await expect(button(page, 'Prepare response')).toHaveCount(0);
  await desk.app`insert into playbook_tasks(case_id,position,title,created_at,updated_at,updated_by_kind)
  select ${id},n,'Additional review '||n,now(),now(),'system' from generate_series(5,200)n`;
  await button(page, 'Refresh tasks').click();
  await expect(page.getByText(/maximum of 200 tasks/)).toBeVisible();
  await expect(add).toHaveCount(0);
});

test('pages the library, inspects an automatic run and follows its case', async ({
  page,
  desk,
}) => {
  const ctx = {
    db: desk.app,
    actor: { kind: 'system' } as const,
    now: () => new Date(Date.now() - 60000),
  };
  for (let i = 0; i < 5; i++)
    await invoke(ctx, 'playbooks.run', { case_id: await makeCase(desk.app), key: 'case_review' });
  await activity(desk.app);
  await page.goto(desk.origin + '/playbooks');
  const history = page.getByRole('list', { name: 'Playbook run history' });
  await page.getByRole('link', { name: '1 of 39 alert rules enabled' }).click();
  await expect(page).toHaveURL(desk.origin + '/detections');
  await page.goBack();
  await expect(history.getByRole('link')).toHaveCount(5);
  await history.getByText('5 steps and context').click();
  await expect(history.getByText(/Events 2/)).toBeVisible();
  await button(page, 'Next page').click();
  await expect(history.getByRole('link')).toHaveCount(1);
  await button(page, 'Previous page').click();
  await expect(history.getByRole('link')).toHaveCount(5);
  await history.getByRole('link').first().click();
  await expect(
    page.getByText('Compare the change and export with their authorisations.')
  ).toBeVisible();
  await expect(page.getByRole('checkbox', { name: /Record whether the same user/ })).toBeEnabled();
  await withinPage(page);
});

test('filters identity metadata, opens a profile by history state and follows its case', async ({
  page,
  desk,
}) => {
  await interruptRead(
    page,
    desk.origin + '/identities',
    'identities.search',
    'Loading identities...'
  );
  await expect(page.getByText('No identities recorded yet.')).toBeVisible();
  const id = randomUUID();
  await desk.app`insert into identities(id,kind,external_id,display_name,team_admin,role) values
  (${id},'user','sample-editor','Example editor',true,'Editor')`;
  await desk.app`insert into identities(kind,external_id,team_admin) select 'user','additional-'||n,false from generate_series(1,16)n`;
  await activity(desk.app);
  await button(page, 'Refresh').click();
  await button(page, 'Next page').click();
  await expect(
    page.getByRole('list', { name: 'Identity results' }).getByRole('listitem')
  ).toHaveCount(2);
  await button(page, 'Previous page').click();
  await expect(
    page.getByRole('list', { name: 'Identity results' }).getByRole('listitem')
  ).toHaveCount(15);
  const query = page.getByLabel('Name or external ID');
  await query.fill('missing identity');
  await query.press('Enter');
  await expect(page.getByText('No identities match these filters.')).toBeVisible();
  await button(page, 'Reset').click();
  await expect(query).toHaveValue('');
  await page.getByLabel('Identity type').selectOption('user');
  await page.getByLabel('Team admin', { exact: true }).selectOption('yes');
  await page.getByLabel('Sort by').selectOption('risk');
  await query.fill('EXAMPLE');
  await button(page, 'Search').click();
  await expect(
    page.getByRole('list', { name: 'Identity results' }).getByRole('listitem')
  ).toHaveCount(1);
  await withinPage(page);
  await page.route('**/capabilities/identities.get', (route) => route.abort(), { times: 1 });
  await page.getByRole('button', { name: /sample-editor/ }).click();
  await expect(page).toHaveURL(desk.origin + '/identity');
  await expect(page.getByRole('alert')).toBeVisible();
  await button(page, 'Refresh').click();
  await expect(page.getByText(id, { exact: true })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Risk score 35' })).toBeVisible();
  await expect(page.getByText(/2 events across [12] active day/)).toBeVisible();
  await page.reload();
  await expect(page.getByText(id, { exact: true })).toBeVisible();
  await withinPage(page);
  await page.getByRole('link', { name: 'Role change followed by export' }).click();
  await expect(page).toHaveURL(/\/cases\//);
  await page.goBack();
  await page.getByRole('link', { name: 'All identities' }).click();
  await page
    .getByRole('button', { name: /additional-/ })
    .first()
    .click();
  await expect(page.getByText('No activity recorded.')).toBeVisible();
  await expect(page.getByText('No open cases.')).toBeVisible();
  await page.getByRole('link', { name: 'All identities' }).click();
  await page.goto(desk.origin + '/identity');
  await page.getByRole('link', { name: 'Browse identities' }).click();
  await expect(page).toHaveURL(desk.origin + '/identities');
});

test('creates, checks, renews and removes reference entries with role and expiration feedback', async ({
  page,
  desk,
}) => {
  await interruptRead(page, desk.origin + '/lists', 'lists.list', 'Loading lists...');
  await expect(page.getByText('No entries on this list.')).toBeVisible();
  const select = page.getByLabel('Reference list', { exact: true });
  await expect(select).toHaveValue('team_admins');
  await expect(button(page, 'Save entry')).toHaveCount(0);
  await button(page, 'New list').click();
  await button(page, 'Cancel').click();
  await button(page, 'New list').click();
  const name = page.getByLabel('List name'),
    create = button(page, 'Create list');
  await name.fill('UPPER');
  await expect(page.getByText('Check the name format.')).toBeVisible();
  await expect(create).toBeDisabled();
  await name.fill('team_admins');
  await expect(page.getByText('A list with this name already exists.')).toBeVisible();
  await name.fill('approved_regions');
  await page.getByLabel('Value type').selectOption('country');
  await page.getByLabel('Description (optional)').fill('Example list');
  await create.click();
  await expect(select).toHaveValue('approved_regions');
  await expect(page.getByText('List created.')).toBeVisible();
  await button(page, 'Edit description').click();
  await button(page, 'Cancel edit').click();
  await button(page, 'Edit description').click();
  await page.getByLabel('Description', { exact: true }).fill('Known regions');
  await button(page, 'Save description').click();
  await expect(page.getByText('Known regions')).toBeVisible();
  const value = page.getByLabel('Value', { exact: true }),
    reason = page.getByLabel('Reason (optional)'),
    when = page.getByLabel('Expires (optional)');
  const save = button(page, 'Save entry');
  await value.fill('invalid');
  await expect(page.getByRole('alert')).toContainText('two-letter ISO country code');
  await expect(save).toBeDisabled();
  await value.fill('ca');
  await reason.fill('Limited review');
  await when.fill('2020-01-01T09:00');
  await expect(page.getByText('Choose a future expiration time.')).toBeVisible();
  await expect(save).toBeDisabled();
  await when.fill('2099-11-10T09:00');
  await save.click();
  await expect(page.getByText('Entry added.')).toBeVisible();
  await expect(page.getByText('CA', { exact: true })).toBeVisible();
  await expect(page.getByText('Limited review')).toBeVisible();
  await desk.owner`update reference_list_entries set expires_at=now()-interval '1 minute' where value='CA'`;
  await button(page, 'Refresh').click();
  await expect(page.getByText(/^Expired /)).toBeVisible();
  await expect(page.getByText(/0 active of 1/)).toBeVisible();
  await value.fill('CA');
  await reason.fill('Renewed');
  await save.click();
  await expect(page.getByText('Entry updated.')).toBeVisible();
  await page.reload();
  await select.selectOption('approved_regions');
  await expect(page.getByText('Renewed')).toBeVisible();
  await withinPage(page);
  await button(page, 'Remove CA').click();
  await button(page, 'Keep').click();
  await button(page, 'Remove CA').click();
  await button(page, 'Confirm removal').click();
  await expect(page.getByText('Entry removed.')).toBeVisible();
  await expect(page.getByText('No entries on this list.')).toBeVisible();
  await desk.app`insert into reference_list_entries(list_id,value,added_by_kind,added_at)
  select l.id,'A'||chr(65+i),'system',now() from reference_lists l cross join generate_series(0,20)i where l.name='approved_regions'`;
  await page.route('**/capabilities/lists.get', (route) => route.abort(), { times: 1 });
  await button(page, 'Refresh').click();
  await expect(page.getByRole('alert')).toBeVisible();
  await button(page, 'Refresh').click();
  await button(page, 'Next page').click();
  await expect(page.getByRole('button', { name: /^Remove / })).toHaveCount(1);
  await button(page, 'Previous page').click();
  await expect(page.getByRole('button', { name: /^Remove / })).toHaveCount(20);
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.reload();
  await select.selectOption('approved_regions');
  await expect(page.getByText(/21 active of 21/)).toBeVisible();
  await expect(button(page, 'New list')).toHaveCount(0);
  await expect(button(page, 'Save entry')).toHaveCount(0);
  await expect(page.getByRole('button', { name: /^Remove / })).toHaveCount(0);
});
test('validates rule drafts, records examples, activates a version and queues a bounded historical evaluation', async ({
  page,
  desk,
}) => {
  await interruptRead(page, desk.origin + '/detections', 'detections.list', 'Loading rules...');
  const select = page.getByLabel(/^Application rule/),
    editor = page.getByLabel('Rule JSON');
  await select.selectOption('role_then_export');
  await expect(editor).toHaveValue(/role_then_export/);
  const original = await editor.inputValue();
  const validate = button(page, 'Validate'),
    check = button(page, 'Test examples'),
    copy = button(page, 'Save a copy');
  await validate.click();
  await expect(page.getByText('Rule format is valid.')).toBeVisible();
  await check.click();
  await expect(page.getByText('All examples passed.')).toBeVisible();
  await button(page, 'Record example results').click();
  await expect(page.getByText('All saved examples passed. Result recorded.')).toBeVisible();
  await button(page, 'Enable rule').click();
  await expect(page.getByText('Rule enabled for new activity.')).toBeVisible();
  await button(page, 'Pause rule').click();
  await expect(page.getByText('Rule paused.')).toBeVisible();
  await editor.fill('{');
  await validate.click();
  await expect(page.getByText('Enter a valid JSON object.')).toBeVisible();
  await expect(select).toBeDisabled();
  await editor.fill('{}');
  await validate.click();
  await expect(page.getByText('Check the rule and examples.')).toBeVisible();
  await expect(copy).toBeDisabled();
  await button(page, 'Discard changes').click();
  await expect(editor).toHaveValue(original);
  const candidate = original
    .replace('role_then_export', 'example_sequence')
    .replaceAll('Role change followed by export', 'Example sequence');
  await editor.fill(candidate);
  await check.click();
  await copy.click();
  await expect(page.getByText('Version 1 saved. Review it before enabling.')).toBeVisible();
  await expect(select).toHaveValue('example_sequence');
  await expect(editor).toHaveValue(/Example sequence/);
  await editor.fill(candidate.replaceAll('Example sequence', 'Updated example'));
  await check.click();
  await button(page, 'Save version').click();
  await expect(page.getByText('Version 2 saved. Review it before enabling.')).toBeVisible();
  const version = page.getByLabel('Saved version');
  await expect(version).toHaveValue('2');
  await version.selectOption('1');
  await expect(editor).toHaveValue(/Example sequence/);
  await expect(button(page, 'Enable rule')).toBeDisabled();
  await version.selectOption('2');
  await expect(editor).toHaveValue(/Updated example/);
  await page.getByText('Evaluate stored activity').click();
  const from = page.getByLabel('From (local)'),
    until = page.getByLabel('Until (local)');
  await from.fill('2025-05-11T12:00');
  await until.fill('2025-05-10T12:00');
  await expect(button(page, 'Queue evaluation')).toBeDisabled();
  await expect(page.getByText(/positive interval/)).toBeVisible();
  await until.fill('2025-05-12T12:00');
  await button(page, 'Queue evaluation').click();
  await expect(page.getByText('Range queued for evaluation.')).toBeVisible();
  await button(page, 'Queue evaluation').click();
  await expect(page.getByText('This range is already queued.')).toBeVisible();
  await withinPage(page);
  await page.getByRole('link', { name: 'historical reviews', exact: true }).click();
  await expect(page).toHaveURL(desk.origin + '/hunts');
  await page.goBack();
  await select.selectOption('example_sequence');
  await expect(editor).toHaveValue(/Updated example/);
  await page.route('**/capabilities/detections.get', (route) => route.abort(), { times: 1 });
  await button(page, 'Refresh').click();
  await expect(page.getByRole('alert')).toBeVisible();
  await button(page, 'Refresh').click();
  await expect(editor).toHaveValue(/Updated example/);
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await button(page, 'Enable rule').click();
  await expect(page.getByRole('alert')).toBeVisible();
  await page.reload();
  await select.selectOption('example_sequence');
  await expect(page.getByText(/Only administrators can change/)).toBeVisible();
  await expect(button(page, 'Save version')).toHaveCount(0);
  await expect(button(page, 'Enable rule')).toHaveCount(0);
  await check.click();
  await expect(page.getByText('All examples passed.')).toBeVisible();
  await page.getByRole('link', { name: 'Historical reviews', exact: true }).click();
  await expect(page).toHaveURL(desk.origin + '/hunts');
});

test('retries adding a task, pages a case history and opens an identity without metadata', async ({
  page,
  desk,
}) => {
  const id = await makeCase(desk.app);
  await desk.app`update cases set identity_keys=array['user:sample-observer'] where id=${id}`;
  await desk.app`insert into alerts(detection_id,case_id,severity,first_event_at,last_event_at)
  select id,${id},severity,now(),now() from detections where builtin order by key limit 6`;
  await processPlaybooks(desk.app, new Date());
  await page.goto(desk.origin + '/cases/' + id);
  const history = page.getByRole('list', { name: 'Playbook run history' });
  await expect(history.getByRole('listitem')).toHaveCount(5);
  await button(page, 'Next page').click();
  await expect(history.getByRole('listitem')).toHaveCount(1);
  await button(page, 'Previous page').click();
  await expect(history.getByRole('listitem')).toHaveCount(5);
  const input = page.getByLabel('New task', { exact: true });
  await input.fill('Check <example> as text');
  await page.route('**/capabilities/playbooks.task_add', (route) => route.abort(), { times: 1 });
  await button(page, 'Add task').click();
  await expect(page.getByRole('alert')).toBeVisible();
  await expect(input).toHaveValue('Check <example> as text');
  await button(page, 'Add task').click();
  await expect(page.getByText('Task added.')).toBeVisible();
  await expect(page.getByRole('checkbox', { name: 'Check <example> as text' })).toBeEnabled();
  await expect(input).toHaveValue('');
  await page.getByRole('button', { name: /sample-observer/ }).click();
  await expect(page.getByText('No identity metadata on file.')).toBeVisible();
  await expect(page.getByText('No contributing alerts.')).toBeVisible();
  await expect(page.getByRole('link', { name: 'Example case' })).toBeVisible();
  await withinPage(page);
});

test('applies each reference type to a synthetic example and filters ordinary identities', async ({
  page,
  desk,
}) => {
  await page.goto(desk.origin + '/lists');
  const kinds = [
    ['address', '192.0.2.0/24', '192.0.2.0/24'],
    ['email_domain', 'EXAMPLE.ORG', 'example.org'],
    ['asn', '0064400', '64400'],
    ['identity', 'user:example', 'user:example'],
    ['user_agent', 'Example client', 'example client'],
    ['string', 'Sample string', 'Sample string'],
  ] as const;
  for (const [kind, raw, canonical] of kinds) {
    await button(page, 'New list').click();
    await page.getByLabel('List name').fill('sample_' + kind);
    await page.getByLabel('Value type').selectOption(kind);
    await button(page, 'Create list').click();
    await expect(page.getByLabel('Reference list', { exact: true })).toHaveValue('sample_' + kind);
    await page.getByLabel('Value', { exact: true }).fill(raw);
    await button(page, 'Save entry').click();
    await expect(page.getByText(canonical, { exact: true })).toBeVisible();
  }
  await desk.app`insert into identities(kind,external_id,team_admin) values
 ('user','sample-user',false),('user','other-user',true),('organisation','example-group',false)`;
  await page.goto(desk.origin + '/identities');
  await page.getByLabel('Team admin', { exact: true }).selectOption('no');
  await page.getByLabel('Identity type').selectOption('organisation');
  await button(page, 'Search').click();
  await expect(
    page.getByRole('list', { name: 'Identity results' }).getByRole('listitem')
  ).toHaveCount(1);
  await page.getByRole('button', { name: /example-group/ }).click();
  await expect(page.getByText('Not a team admin')).toBeVisible();
  await withinPage(page);
});

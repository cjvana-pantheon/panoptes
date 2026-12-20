import { randomUUID } from 'node:crypto';
import { invoke, type Actor } from '@panoptes/capabilities';
import type { Sql } from '@panoptes/db';
import type { Locator, Page } from '@playwright/test';
import { z } from 'zod';
import { responseCycle } from '../apps/worker/src/response.js';
import { test, expect } from './desk.js';
import { seedCase } from './investigator-fixture.js';

const button = (scope: Page | Locator, name: string) =>
  scope.getByRole('button', { name, exact: true });
const field = (scope: Page | Locator, name: string) => scope.getByLabel(name, { exact: true });
const link = (scope: Page | Locator, name: string) =>
  scope.getByRole('link', { name, exact: true });

// Hold just one browser request. The retry goes to the real local service.
async function interrupt(
  page: Page,
  operation: 'cases.get' | 'cases.update' | 'cases.add_note' | 'response.record'
) {
  const gate = Promise.withResolvers<void>();
  await page.route(
    '**/capabilities/' + operation,
    async (route) => {
      await gate.promise;
      if (operation === 'cases.get')
        await route.fulfill({
          status: 403,
          json: { error: { code: 'forbidden', message: 'Not permitted' } },
        });
      else await route.abort('failed');
    },
    { times: 1 }
  );
  return gate.resolve;
}

async function checkTable(page: Page, name: 'Alerts' | 'Cases' | 'Timeline', headers: string[]) {
  const table = page.getByRole('table', { name, exact: true });
  await expect(table.locator('th')).toHaveText(headers);
  const row = table.locator('tbody tr').first();
  await expect(row.getByRole('cell')).toHaveCount(headers.length);
  if (await table.evaluate((el) => getComputedStyle(el).display === 'block')) {
    const labels = await row
      .locator('[data-label]:visible')
      .evaluateAll((nodes) => nodes.map((el) => el.getAttribute('data-label')));
    const expected =
      name === 'Timeline' ? headers : headers.slice(1, name === 'Alerts' ? -1 : undefined);
    expect(labels).toEqual(expected);
  }
  const frame = table.locator('..');
  if (await frame.evaluate((el) => el.scrollWidth > el.clientWidth + 1)) {
    const scroll = page.getByRole('region', { name: name + ' horizontal scroll' });
    await expect(scroll).toHaveAttribute('tabindex', '0');
    await scroll.focus();
    await page.keyboard.press('ArrowRight');
    await expect.poll(() => scroll.evaluate((el) => el.scrollLeft)).toBeGreaterThan(0);
    await row.getByRole('cell').last().scrollIntoViewIfNeeded();
  }
  await expect(row.getByRole('cell').last()).toBeVisible();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)
  ).toBe(true);
}

async function openProfile(page: Page, scope: Locator, origin: string, id: string) {
  await scope.getByRole('button', { name: id }).press('Enter');
  await expect(page).toHaveURL(origin + '/identity');
  await expect(page.getByRole('heading', { name: id, exact: true })).toBeVisible();
  await page.goBack();
}

async function checkFreshTab(page: Page, kind: 'cases' | 'alerts') {
  const fresh = await page.context().newPage();
  try {
    await fresh.goto(page.url());
    const cases = kind === 'cases';
    await expect(field(fresh, cases ? 'Case title or ID' : 'Rule name or key')).toHaveValue('');
    await expect(fresh.getByTestId(cases ? 'case-row' : 'alert-row')).toHaveCount(cases ? 1 : 25);
  } finally {
    await fresh.close();
  }
}

test('pages through ordered alerts, restores the query, then refreshes and opens a private subject', async ({
  page,
  desk,
}) => {
  const id = await seedCase(desk.app, 'Approval history');
  const other = await seedCase(desk.app, 'Release history');
  await desk.app`update detections set title='Release pattern'
 where id in (select detection_id from alerts where case_id=${other})`;
  await desk.app`update alerts set actor_kind='user',actor_id='sample-editor',state='investigating',network='192.0.2.0/24' where case_id=${id}`;
  await desk.app`insert into alerts(detection_id,severity,summary,first_event_at,last_event_at)
 select detection_id,'low','Sample alert '||n,now()-interval '2 days',now()-n*interval '1 hour'
 from alerts cross join generate_series(1,26) n where case_id=${id}`;
  await page.goto(desk.origin + '/alerts');
  const query = field(page, 'Rule name or key');
  const rows = page.getByTestId('alert-row');
  const next = button(page, 'Next page'),
    previous = button(page, 'Previous page');
  await expect(rows).toHaveCount(25);
  await expect(previous).toBeDisabled();
  await expect(rows.last()).toContainText('Sample alert 23');
  await query.fill('Sign-in');
  await query.press('Enter');
  await expect(rows.last()).toContainText('Sample alert 24');
  await expect(next).toBeEnabled();
  await next.press('Enter');
  const last = ['Sample alert 25', 'Sample alert 26'];
  await expect(rows).toContainText(last);
  await expect(rows).toHaveCount(2);
  await expect(next).toBeDisabled();
  await page.reload();
  await expect(query).toHaveValue('Sign-in');
  await expect(rows).toContainText(last);
  await expect(page).toHaveURL(desk.origin + '/alerts');
  await checkFreshTab(page, 'alerts');
  await previous.press('Enter');
  await expect(rows).toHaveCount(25);
  await expect(rows.last()).toContainText('Sample alert 24');
  await expect(previous).toBeDisabled();
  const clear = button(page, 'Clear filters');
  await clear.click();
  await expect(query).toHaveValue('');
  await expect(rows.last()).toContainText('Sample alert 23');
  await next.click();
  await expect(rows).toHaveCount(3);
  await clear.press('Enter');
  await expect(rows).toHaveCount(25);
  await expect(clear).toBeDisabled();
  await expect(rows.last()).toContainText('Sample alert 23');

  await field(page, 'State').selectOption('investigating');
  await expect(rows).toHaveCount(1);
  await expect(rows).toContainText('192.0.2.0/24');
  const summary = 'Current alert summary ' + 'sample'.repeat(50);
  await desk.app`update alerts set summary=${summary} where case_id=${id}`;
  await button(page, 'Search').press('Enter');
  await expect(rows).toContainText(summary);
  await checkTable(page, 'Alerts', [
    'Rule & summary',
    'Severity',
    'State',
    'About',
    'Event window',
    'Case',
  ]);
  await openProfile(page, rows, desk.origin, 'sample-editor');
  await expect(field(page, 'State')).toHaveValue('investigating');
  await expect(rows).toHaveCount(1);
  await link(rows, 'Open case').press('Enter');
  await expect(page).toHaveURL(desk.origin + '/cases/' + id);
});

test('refreshes a renamed case and keeps private queue filters local to the right entry', async ({
  page,
  desk,
}) => {
  const id = await seedCase(desk.app, 'Selection review');
  const owner = randomUUID();
  await desk.app`insert into accounts(id,email,role,display_name) values(${owner},'other@example.test','member',${'Owner' + 'z'.repeat(100)})`;
  await desk.app`update cases set identity_keys=array['user:first-editor','user:second-editor'],assignee_account_id=${owner} where id=${id}`;
  await page.goto(desk.origin + '/cases');
  const query = field(page, 'Case title or ID');
  const row = page.getByTestId('case-row');
  await query.fill('Selection');
  await query.press('Enter');
  await expect(row).toContainText('Selection review');
  const title = 'Selection updated ' + 'review'.repeat(45);
  await desk.app`update cases set title=${title} where id=${id}`;
  await button(page, 'Search').click();
  await expect(link(row, title)).toBeVisible();
  await checkTable(page, 'Cases', ['Case', 'Severity', 'Status', 'Assignee', 'Latest alert']);
  await openProfile(page, row, desk.origin, 'second-editor');
  await expect(query).toHaveValue('Selection');
  await page.reload();
  await expect(query).toHaveValue('Selection');
  await expect(page).toHaveURL(desk.origin + '/cases');
  await checkFreshTab(page, 'cases');
  for (const change of [{ account: owner }, { kind: 'alerts' }, { severity: 'unknown' }]) {
    await page.evaluate(
      ({ account, change }) => {
        const entry = {
          kind: 'cases',
          account,
          q: 'do not restore',
          state: '',
          status: 'closed',
          severity: 'critical',
          mine: true,
          cursors: ['invalid'],
          ...change,
        };
        history.replaceState({ incident: JSON.stringify(entry) }, '');
      },
      { account: desk.accountId, change }
    );
    await page.reload();
    await expect(query).toHaveValue('');
    await expect(field(page, 'Status')).toHaveValue('open');
    await expect(field(page, 'Severity')).toHaveValue('');
    await expect(row).toContainText(title);
  }
});

test('recovers a case read and interrupted member edits while respecting deliberate severity choices', async ({
  page,
  desk,
}) => {
  const id = await seedCase(desk.app, 'Transfer review');
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  const url = desk.origin + '/cases/' + id;
  const releaseRead = await interrupt(page, 'cases.get');
  try {
    await page.goto(url);
    await expect(page.getByText('Loading...', { exact: true }).first()).toBeVisible();
  } finally {
    releaseRead();
  }
  await expect(page.getByRole('alert')).toBeVisible();
  await button(page, 'Retry').press('Enter');
  await expect(page).toHaveURL(url);
  await expect(page.getByRole('heading', { name: 'Transfer review' })).toBeVisible();
  await page.locator('.case-heading code').click();
  await expect.poll(() => page.evaluate(() => window.getSelection()?.toString())).toBe(id);
  await expect(button(page, 'Prepare response')).toHaveCount(0);
  await expect(button(page, 'Request investigation')).toBeVisible();
  const assignee = page.getByTestId('case-assignee');
  await expect(assignee).toHaveText('Unassigned');

  const severity = field(page, 'Severity');
  const releaseUpdate = await interrupt(page, 'cases.update');
  try {
    await button(page, 'Assign to me').click();
    await expect(severity).toBeDisabled();
    await expect(button(page, 'Close case')).toBeDisabled();
  } finally {
    releaseUpdate();
  }
  await expect(page.getByRole('alert')).toBeVisible();
  await expect(assignee).toHaveText('Unassigned');
  await button(page, 'Assign to me').press('Enter');
  await expect(assignee).toHaveText('You');
  await expect(page.getByRole('alert')).toHaveCount(0);

  const note = field(page, 'New note');
  const add = button(page, 'Add note');
  await note.fill('   ');
  await expect(add).toBeDisabled();
  await expect(page.getByText('Enter text to add a note.')).toBeVisible();
  await note.fill('p'.repeat(20001));
  expect((await note.inputValue()).length).toBe(20000);
  const draft = 'The next shift will verify the event time.';
  await note.fill(draft);
  const releaseNote = await interrupt(page, 'cases.add_note');
  try {
    await add.click();
    await expect(note).not.toBeEditable();
  } finally {
    releaseNote();
  }
  await expect(page.getByRole('alert')).toBeVisible();
  await expect(note).toHaveValue(draft);
  expect(await desk.app`select id from case_notes where case_id=${id}`).toHaveLength(0);

  // A concurrent edit must update an untouched selector but not replace an explicit pending choice.
  await desk.app`update cases set severity='medium' where id=${id}`;
  await add.press('Enter');
  await expect(note).toHaveValue('');
  await expect(page.locator('.case-facts')).toContainText('Medium');
  await expect(severity).toHaveValue('medium');
  await severity.selectOption('low');
  await button(page, 'Unassign me').click();
  await expect(assignee).toHaveText('Unassigned');
  await expect(severity).toHaveValue('low');
  await button(page, 'Save severity').click();
  await expect(page.locator('.case-facts')).toContainText('Low');
  await page.reload();
  await expect(severity).toHaveValue('low');
  const notes = page.getByRole('list', { name: 'Notes', exact: true }).getByRole('listitem');
  await expect(notes).toHaveCount(1);
  await expect(notes).toContainText(draft);
  const other = await seedCase(desk.app, 'Separate case');
  await note.fill('Private draft for transfer review');
  await link(page, 'Back to cases').click();
  await link(page, 'Separate case').click();
  await expect(page).toHaveURL(desk.origin + '/cases/' + other);
  await expect(note).toHaveValue('');
  await expect(page.getByText('No notes yet.')).toBeVisible();
});

test('reads keyboard evidence, expands a limited timeline and follows an actor and a related finding', async ({
  page,
  desk,
}) => {
  const id = await seedCase(desk.app, 'Linked evidence');
  // The two alerts share two events. More than 500 distinct events are linked.
  await desk.app`insert into alerts(detection_id,case_id,severity,event_ids,event_count,first_event_at,last_event_at)
 select detection_id,case_id,'medium',event_ids,2,first_event_at,last_event_at from alerts where case_id=${id}`;
  await desk.app`with added as (
 insert into events(ingest_key,source,at,action,outcome,actor_kind,actor_id,target_kind,target_id)
 select 'history_'||n,'example',now()-interval '2 minutes'+n*interval '1 millisecond','file_reviewed','success',
 case when n=1 then 'user' else 'system' end,case when n=1 then 'timeline-reviewer' end,'repo','demo'
 from generate_series(1,501) n returning id)
 update alerts set event_ids=event_ids||array(select id from added),event_count=503,
 evidence=jsonb_build_object('sample',repeat('x',4800)) where case_id=${id} and severity='high'`;
  const [finding] = await desk.app<{ id: string }[]>`with a as (
 insert into assets(kind,key,name) values('repo','repo:demo','Example') returning id)
 insert into findings(title,asset_id,fingerprint,rule_id,status,severity,source,first_seen_at)
 select 'Review receipt',id,'sample-entry','review','open','medium','scanner',now() from a returning id`;
  const url = desk.origin + '/cases/' + id;
  await page.goto(url);
  const alert = page.locator('.case-alerts li').filter({ hasText: '503 events' });
  await expect(alert).toHaveCount(1);
  const evidence = alert.getByText('Evidence', { exact: true });
  await evidence.press('Enter');
  const sample = alert.locator('pre');
  await page.keyboard.press('Tab');
  await expect(sample).toBeFocused();
  expect(await sample.evaluate((el) => el.scrollHeight > el.clientHeight)).toBe(true);
  await page.keyboard.press('End');
  await expect
    .poll(() => sample.evaluate((el) => el.scrollHeight - el.scrollTop - el.clientHeight))
    .toBeLessThanOrEqual(1);
  await page.keyboard.press('Shift+Tab');
  await expect(evidence).toBeFocused();
  await evidence.press('Space');
  await expect(sample).toBeHidden();
  const history = page.getByRole('region', { name: 'Case history and handoff' });
  await expect(history).toContainText('Alerts reported 505 events');
  await expect(history).toContainText('Retained activity spans');
  await expect(history.getByText('Retained events', { exact: true }).locator('..')).toContainText(
    '503'
  );
  await expect(page.getByRole('heading', { name: 'Timeline (500 of 503 events)' })).toBeVisible();
  const events = page.getByRole('table', { name: 'Timeline', exact: true }).locator('tbody tr');
  await expect(events).toHaveCount(50);
  await expect(events.last()).toContainText('System');
  await checkTable(page, 'Timeline', [
    'Time',
    'Action',
    'Outcome',
    'Actor',
    'Target',
    'From',
    'Source',
  ]);
  const expand = button(page, 'Show all 500 events');
  await expand.press('Enter');
  await expect(events).toHaveCount(500);
  await expect(expand).toHaveCount(0);
  await openProfile(
    page,
    events.filter({ hasText: 'timeline-reviewer' }),
    desk.origin,
    'timeline-reviewer'
  );
  await expect(page).toHaveURL(url);
  await expect(page.locator('.case-findings')).toContainText('repo:demo');
  await link(page, 'Review receipt').press('Enter');
  await expect(page).toHaveURL(desk.origin + '/findings/' + finding!.id);
  await expect(page.getByRole('main')).toContainText('Review receipt');
  await page.goBack();
  await expect(page).toHaveURL(url);
  await expect(events).toHaveCount(50);
  const [empty] = await desk.app<
    { id: string }[]
  >`insert into cases(title,written_by_kind,severity) values('Unlinked history','system','low') returning id`;
  await page.goto(desk.origin + '/cases/' + empty!.id);
  await expect(page.getByText('No alerts are linked.', { exact: false })).toBeVisible();
  await expect(page.getByText('No identity or network is linked to this case.')).toBeVisible();
  await expect(page.getByText('No analysis has been requested for this case.')).toBeVisible();
  await expect(page.getByText('No event.', { exact: true })).toBeVisible();
});

test('starts the manual playbook from the library and preserves a corrected signed conclusion', async ({
  page,
  desk,
}) => {
  const id = await seedCase(desk.app, 'Review checklist');
  await page.goto(desk.origin + '/playbooks');
  const library = page.getByRole('region', { name: 'Library' });
  await expect(library.getByRole('heading', { name: 'Case review v1' })).toBeVisible();
  const tasks = [
    'Check the sequence of events and the affected people.',
    'Write a case note describing the impact and owner.',
    'Record the decision and follow-up date before closing.',
  ];
  for (const task of tasks) await expect(library.getByText(task, { exact: true })).toBeVisible();
  await link(page, 'Open cases').press('Enter');
  await link(page, 'Review checklist').click();
  await button(page, 'Start case review').click();
  await expect(page.getByText('Case review started.')).toBeVisible();
  for (const name of tasks) {
    const task = page.getByRole('checkbox', { name });
    await expect(task).toBeEnabled();
    await expect(task).not.toBeChecked();
  }
  const history = page.getByRole('region', { name: 'Case history and handoff' });
  const modal = page.getByRole('dialog', { name: 'Sign a case conclusion' });
  const first = 'The next shift needs to check the timing.';
  const second = 'The owner confirmed the timing was expected.';
  for (const [assessment, brief] of [
    ['follow_up', first],
    ['expected', second],
  ] as const) {
    await button(history, 'Write conclusion').click();
    await field(modal, 'Assessment').selectOption(assessment);
    await field(modal, 'Your conclusion').fill(brief);
    await button(modal, 'Sign conclusion').press('Enter');
    await expect(modal).toHaveCount(0);
    await expect(history).toContainText(brief);
  }
  await page.reload();
  const summary = history.getByText(/Signed by you on/).locator('..');
  await expect(summary).toContainText(second);
  await expect(summary).not.toContainText(first);
  await field(history, 'History filter').selectOption('conclusions');
  const entries = history.getByRole('list', { name: 'Recorded changes' }).getByRole('listitem');
  await expect(entries).toHaveCount(2);
  for (const brief of [first, second])
    await expect(entries.filter({ hasText: brief }).locator('time')).toHaveAttribute(
      'datetime',
      /T/
    );
  await page.goto(desk.origin + '/playbooks');
  const runs = page.getByRole('list', { name: 'Playbook run history' });
  await expect(runs.getByRole('link')).toHaveCount(1);
  await expect(runs.getByRole('link')).toHaveAttribute('href', '/cases/' + id);
  await expect(runs).toContainText('Case review v1');
  await expect(runs).toContainText('Manual');
  await runs.getByText('2 steps and context').press('Enter');
  await expect(runs).toContainText('Alerts 1 · Events 2');
});

function responseControls(page: Page) {
  const modal = page.getByRole('dialog');
  const queue = page.getByRole('list', { name: 'Responses' });
  const review = queue.getByRole('button', { name: /^Review / });
  const record = queue.getByRole('button', { name: /^Record outcome / });
  const details = queue.getByRole('button', { name: /^Details / });
  const refresh = button(page, 'Refresh');
  return { modal, queue, review, record, details, refresh };
}

async function dismiss(page: Page, opener: Locator) {
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(opener).toBeFocused();
}

async function verifyModal(page: Page, modal: Locator) {
  await expect(modal).toBeVisible();
  expect(
    await modal.evaluate((el) => el.matches(':modal') && el.scrollWidth <= el.clientWidth + 1)
  ).toBe(true);
  await page.mouse.click(2, 2);
  await expect(modal).toBeVisible();
}

test('moves a case draft to the intended case and recovers an interrupted outcome on its direct link', async ({
  page,
  desk,
}) => {
  const original = await seedCase(desk.app, 'Original case');
  const target = await seedCase(desk.app, 'Case to review');
  const { queue, modal, review, record, details, refresh } = responseControls(page);
  await page.goto(desk.origin + '/cases/' + original);
  const prepare = button(page, 'Prepare response');
  await prepare.click();
  const caseInput = modal.getByLabel('Case (optional)');
  const cancel = button(modal, 'Cancel');
  await expect(caseInput).toHaveValue(original);
  await cancel.click();
  await expect(page.getByText('No proposals are linked to this case.')).toBeVisible();
  await link(page, 'Case ' + original.slice(0, 8)).press('Enter');
  await expect(page).toHaveURL(desk.origin + '/cases/' + original);
  await prepare.click();
  await field(modal, 'Source').selectOption('manual-staging');
  const action = field(modal, 'Action');
  const targetInput = modal.getByLabel('Target ID');
  await action.selectOption('verify_change');
  await targetInput.fill('change-1');
  await action.selectOption('preserve_evidence');
  await expect(targetInput).toHaveValue('');
  await targetInput.fill(target);
  await caseInput.selectOption(target);
  const reason = modal.getByLabel('Reason');
  const firstLine = 'Keep the example reference for review.';
  await reason.fill(firstLine);
  await reason.press('Enter');
  await expect(reason).toHaveValue(firstLine + '\n');
  await page.keyboard.insertText('Local example.');
  await targetInput.press('Enter');
  await expect(page).toHaveURL(/\/response\/[a-f0-9-]+$/);
  const [row] = await desk.app<{ id: string }[]>`select id from response_actions`;
  const url = desk.origin + '/response/' + row!.id;
  await expect(page).toHaveURL(url);
  expect(await desk.app`select case_id,target_id,reason from response_actions`).toEqual([
    { case_id: target, target_id: target, reason: firstLine + '\nLocal example.' },
  ]);
  await expect(button(page, 'New proposal')).toHaveCount(0);
  await expect(field(page, 'Response status')).toHaveCount(0);
  await link(queue, 'Case ' + target.slice(0, 8)).click();
  await expect(page).toHaveURL(desk.origin + '/cases/' + target);
  await expect(page.getByRole('heading', { name: 'Case to review' })).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL(url);

  await review.press('Enter');
  await expect(modal).toContainText(firstLine);
  await dismiss(page, review);
  await review.click();
  await button(modal, 'Approve once').click();
  await expect(queue).toContainText('Awaiting outcome');
  await page.reload();
  const outcome = field(modal, 'Outcome'),
    evidence = modal.getByLabel('Operator evidence');
  await record.press('Enter');
  await expect(modal).toContainText(row!.id);
  await dismiss(page, record);
  await record.click();
  await outcome.selectOption('failed');
  await evidence.fill('Discard this local example.');
  await cancel.click();
  await expect(record).toBeFocused();
  await record.click();
  await expect(outcome).toHaveValue('');
  await expect(evidence).toHaveValue('');
  await outcome.selectOption('no_change');
  const note = 'Fixture reviewed without a change. '.repeat(45).trim();
  await evidence.fill(note);
  const submit = button(modal, 'Record outcome');
  const release = await interrupt(page, 'response.record');
  try {
    await submit.click();
    await expect(button(modal, 'Recording...')).toBeDisabled();
    await expect(cancel).toBeDisabled();
    await page.keyboard.press('Escape');
    await expect(modal).toBeVisible();
  } finally {
    release();
  }
  await expect(modal.getByRole('alert')).toBeVisible();
  await expect(evidence).toHaveValue(note);
  await cancel.click();
  await refresh.click();
  await expect(queue).toContainText('Awaiting outcome');
  await record.click();
  await outcome.selectOption('no_change');
  await evidence.fill(note);
  await submit.click();
  await expect(queue).toContainText('No change');
  await details.press('Enter');
  await expect(modal).toContainText(note);
  await verifyModal(page, modal);
  await dismiss(page, details);
  await expect(page).toHaveURL(url);
  expect(await desk.app`select state from response_actions`).toEqual([{ state: 'no_change' }]);
});

function administrator(db: Sql, id: string, at = new Date()) {
  const actor: Actor = { kind: 'account', id, scopes: ['admin'] };
  return { db, actor, now: () => at };
}

async function propose(db: Sql, account: string, at = new Date()) {
  const result = await invoke(administrator(db, account, at), 'response.propose', {
    source: 'manual-staging',
    action: 'review_access',
    target_id: 'account-16',
    reason: 'Confirm the ownership record in this fictional example. '.repeat(30).trim(),
  });
  return z.object({ id: z.guid() }).parse(result).id;
}

test('refreshes a single response after a competing approval and limits outcome controls to its reviewer', async ({
  page,
  desk,
}) => {
  const id = await propose(desk.app, desk.accountId);
  const other = randomUUID();
  await desk.app`insert into accounts(id,email,role,display_name) values(${other},'second@example.test','admin','Second reviewer')`;
  const { queue, review, record, modal, details, refresh } = responseControls(page);
  const url = desk.origin + '/response/' + id;
  await page.goto(url);
  await review.click();
  await verifyModal(page, modal);
  const approve = button(modal, 'Approve once');
  const reject = button(modal, 'Reject');
  await reject.focus();
  await page.keyboard.press('Tab');
  await expect(approve).toBeFocused();
  await expect(approve).toBeInViewport();
  await page.keyboard.press('Shift+Tab');
  await expect(reject).toBeFocused();

  const [proposal] = await desk.app<
    { digest: string }[]
  >`select digest from response_actions where id=${id}`;
  await invoke(administrator(desk.app, other), 'response.approve', {
    id,
    digest: proposal!.digest,
  });
  await approve.click();
  await expect(modal.getByRole('alert')).toBeVisible();
  await button(modal, 'Cancel').click();
  await refresh.click();
  await expect(queue).toContainText('Awaiting outcome');
  await expect(page).toHaveURL(url);
  await expect(record).toHaveCount(0);
  await details.click();
  await expect(modal).toContainText('Only the approving administrator can record the outcome.');
  await button(modal, 'Close').click();
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.reload();
  await details.click();
  await expect(modal).toContainText(id);
  await expect(button(modal, 'Record outcome')).toHaveCount(0);
  await expect(approve).toHaveCount(0);
  await expect(reject).toHaveCount(0);
  expect(await desk.app`select state,approved_by_account_id from response_actions`).toEqual([
    { state: 'approved', approved_by_account_id: other },
  ]);
});

test('expires an open proposal and shows only the stored read-only result after refresh', async ({
  page,
  desk,
}) => {
  // A proposal has 24 hours to be decided. Advance only this browser and the isolated expiry pass.
  const now = Date.now();
  const id = await propose(desk.app, desk.accountId, new Date(now - 24 * 3600000 + 120000));
  await page.clock.install({ time: new Date(now) });
  const { queue, modal, review, details, refresh } = responseControls(page);
  await page.goto(desk.origin + '/response');
  await review.click();
  await expect(button(modal, 'Approve once')).toBeEnabled();
  await page.clock.fastForward(180000);
  await expect(modal).toContainText('Expired');
  await expect(modal).toContainText('This response is no longer actionable.');
  await expect(button(modal, 'Approve once')).toHaveCount(0);
  await expect(button(modal, 'Reject')).toHaveCount(0);
  await button(modal, 'Close').click();
  await responseCycle(desk.app, new Date(now + 180000));
  await refresh.click();
  await expect(queue).toContainText('Expired');
  await expect(review).toHaveCount(0);
  await details.click();
  await expect(modal).toContainText(id);
  expect(await desk.app`select state,approved_at,started_at from response_actions`).toEqual([
    { state: 'expired', approved_at: null, started_at: null },
  ]);
});

import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import type { Sql } from '@panoptes/db';
import type { Page } from '@playwright/test';
import { z } from 'zod';
import { test, expect } from './desk.js';

async function openCase(db: Sql) {
  const id = randomUUID();
  await db`insert into cases(id,title,severity,written_by_kind)
    values(${id},'Sample incident','medium','system')`;
  return id;
}
function panel(page: Page) {
  const history = page.getByRole('region', { name: 'Case history and handoff' });
  const button = (name: string) => page.getByRole('button', { name, exact: true });
  const entries = history.getByRole('list', { name: 'Recorded changes' });
  const filter = history.getByLabel('History filter');
  const modal = page.getByRole('dialog', { name: 'Sign a case conclusion' });
  const assessment = modal.getByLabel('Assessment', { exact: true });
  const brief = modal.getByLabel('Your conclusion', { exact: true });
  const sign = modal.getByRole('button', { name: 'Sign conclusion' });
  return { history, button, entries, filter, modal, assessment, brief, sign };
}
async function fits(page: Page) {
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1
    )
  ).toBe(true);
}
async function download(page: Page, name: 'JSON' | 'Markdown') {
  const pending = page.waitForEvent('download');
  await panel(page)
    .button('Download ' + name)
    .click();
  const file = await pending;
  expect(file.suggestedFilename()).toBe('incident-handoff.' + (name === 'JSON' ? 'json' : 'md'));
  return readFile(await file.path(), 'utf8');
}

test('opens the activity history, walks each filter and follows the case back after reload', async ({
  page,
  desk,
}) => {
  const id = await openCase(desk.app);
  const { history, button, entries, filter } = panel(page);
  const item = randomUUID(),
    runner = randomUUID(),
    run = randomUUID();
  await desk.app`insert into events(ingest_key,source,actor_kind,actor_id,action,outcome,at)
    values('sample','sample-app','user','internal-user','export','success',now())`;
  await desk.app`insert into alerts(detection_id,case_id,severity,first_event_at,last_event_at,event_count,event_ids)
    select d.id,${id},'high',e.at,e.at,4,array[e.id] from detections d cross join events e where d.key='role_then_export'`;
  await desk.app`insert into analysis_items(id,kind,subject_id,state) values(${item},'case',${id},'done')`;
  await desk.owner`insert into api_tokens(id,owner_account_id,name,token_hash,prefix,scopes,expires_at,revoked_at)
    values(${runner},${desk.accountId},'Archived runner','disabled','archived',array['investigate'],now(),now())`;
  await desk.app`insert into investigator_runs(id,item_id,case_id,runner_id,evidence_hash,started_at,outcome)
    values(${run},${item},${id},${runner},'example',now(),'running')`;
  await desk.app`update investigator_runs set outcome='draft',finished_at=now() where id=${run}`;
  await desk.app`update investigator_runs set outcome='dismissed',reviewed_at=now(),reviewed_by=${desk.accountId} where id=${run}`;
  const request = async (name: string, data: object) => {
    const res = await page.request.post(desk.origin + '/api/v1/capabilities/response.' + name, {
      headers: { origin: desk.origin },
      data,
    });
    expect(res.ok()).toBe(true);
  };
  await request('propose', {
    source: 'manual-staging',
    action: 'verify_change',
    case_id: id,
    target_id: 'sample',
    reason: 'Check sample evidence.',
  });
  const [decision] = await desk.app<
    { id: string; digest: string }[]
  >`select id,digest from response_actions where case_id=${id}`;
  if (!decision) throw new Error('No proposal');
  await request('approve', decision);
  await request('record', { ...decision, note: 'Recorded privately.', outcome: 'done' });

  await page.goto(desk.origin + '/cases');
  await page.getByRole('link', { name: 'Sample incident' }).click();
  await expect(history).toContainText('No signed conclusion yet.');
  await expect(history).toContainText('Alerts reported 4 events.');
  await expect(entries.getByRole('listitem')).toHaveCount(5);
  await expect(entries.getByRole('listitem').first()).toContainText('Case opened');
  await expect(button('Earlier entries')).toBeDisabled();
  await button('Later entries').press('Enter');
  await expect(entries).toContainText('approved');
  await expect(button('Later entries')).toBeDisabled();
  await button('Earlier entries').click();
  await expect(entries).toContainText('Case opened');
  await filter.selectOption('alerts');
  await expect(entries).toContainText('role_then_export');
  await expect(entries).toContainText('4 events reported');
  await filter.selectOption('drafts');
  await expect(entries).toContainText('ready for review');
  await expect(entries).toContainText('dismissed');
  await filter.selectOption('responses');
  await expect(entries.getByRole('listitem')).toHaveCount(3);
  await expect(entries).toContainText('approved');
  await expect(entries).toContainText('done');
  await expect(entries).toContainText('Verify a change');
  await expect(entries).not.toContainText('Recorded privately.');
  await filter.selectOption('conclusions');
  await expect(history).toContainText('No entries match this filter.');
  await filter.selectOption('notes');
  await page.getByLabel('New note').fill('Local note <em>kept as text</em>');
  await button('Add note').click();
  await expect(entries).toContainText('Local note <em>kept as text</em>');
  await expect(entries.locator('em')).toHaveCount(0);
  await filter.selectOption('tasks');
  await page.getByLabel('New task').fill('Review sample notes');
  await button('Add task').click();
  await expect(entries).toContainText('Review sample notes');
  const checkbox = page.getByRole('checkbox', { name: 'Review sample notes' });
  await checkbox.click();
  await expect(checkbox).toBeChecked();
  await expect(entries).toContainText('completed');
  await checkbox.press('Space');
  await expect(checkbox).not.toBeChecked();
  await expect(entries).toContainText('reopened');
  await button('Start case review').click();
  await expect(history).toContainText('0 of 4');
  // A checklist and its tasks can share a timestamp, so verify both complete pages.
  await expect(entries.getByRole('listitem')).toHaveCount(5);
  const firstPage = await entries.innerText();
  await button('Later entries').click();
  await expect(entries.getByRole('listitem')).toHaveCount(2);
  expect(firstPage + ' ' + (await entries.innerText())).toContain('Manual checklist started');
  await filter.selectOption('case');
  await button('Assign to me').click();
  await expect(entries).toContainText('Case assigned');
  await button('Close case').click();
  await expect(entries).toContainText('Status changed to closed');
  await button('Reopen case').click();
  await expect(entries).toContainText('Status changed to open');
  await filter.selectOption('all');
  await expect(entries.getByRole('listitem')).toHaveCount(5);
  await fits(page);
  await page.reload();
  await expect(history).toContainText('0 of 4');
  await page.getByRole('link', { name: 'Back to cases' }).click();
  await expect(page).toHaveURL(desk.origin + '/cases');
  await page.getByRole('link', { name: 'Sample incident' }).click();
  await expect(entries).toContainText('Case opened');
});

test('validates and signs a member conclusion, then downloads both complete redacted handoffs', async ({
  page,
  desk,
}) => {
  const id = await openCase(desk.app);
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await desk.app`insert into case_notes(case_id,body,author_kind)
      select ${id},'Internal note '||n,'system' from generate_series(1,8)n`;
  await page.goto(desk.origin + '/cases/' + id);
  const { history, button, filter, modal, assessment, brief, sign } = panel(page);
  await button('Write conclusion').click();
  await expect(modal).toBeVisible();
  await expect(sign).toBeDisabled();
  await assessment.selectOption('expected');
  await assessment.selectOption('inconclusive');
  await brief.fill('  ');
  await expect(sign).toBeDisabled();
  await brief.fill('x'.repeat(2100));
  await expect(brief).toHaveValue('x'.repeat(2000));
  await button('Cancel').click();
  await expect(modal).toHaveCount(0);
  await button('Write conclusion').click();
  await expect(brief).toHaveValue('');
  await assessment.selectOption('confirmed_issue');
  await page.keyboard.press('Escape');
  await expect(modal).toHaveCount(0);
  expect(await desk.app`select id from case_conclusions`).toHaveLength(0);
  await button('Write conclusion').click();
  await assessment.selectOption('follow_up');
  const body = 'Internal observation. ' + 'x'.repeat(250);
  await brief.fill(body);
  await fits(page);
  const pause = Promise.withResolvers<void>();
  await page.route(
    '**/capabilities/timeline.conclude',
    async (route) => {
      await pause.promise;
      await route.continue();
    },
    { times: 1 }
  );
  try {
    await sign.click();
    await expect(button('Signing...')).toBeDisabled();
    await expect(button('Cancel')).toBeDisabled();
  } finally {
    pause.resolve();
  }
  await expect(history).toContainText('Conclusion signed.');
  await expect(history).toContainText('Signed by you on');
  await expect(history).toContainText(body);
  const [signed] = await desk.app<
    { author_id: string; signed_at: Date }[]
  >`select author_id,signed_at from case_conclusions where case_id=${id}`;
  expect(signed?.author_id).toBe(desk.accountId);
  await expect(history.getByText(/Signed by you on/).locator('time')).toHaveAttribute(
    'datetime',
    signed?.signed_at.toISOString() ?? ''
  );
  await fits(page);
  await page.reload();
  await expect(history).toContainText(body);
  await filter.selectOption('conclusions');
  await expect(history.getByRole('listitem')).toHaveCount(1);
  const json = await download(page, 'JSON');
  const md = await download(page, 'Markdown');
  const packet = z
    .object({
      summary: z.object({ operations: z.int(), signoff: z.object({ assessment: z.string() }) }),
      history: z.array(z.unknown()),
    })
    .parse(JSON.parse(json));
  expect(packet.history).toHaveLength(10);
  expect(packet.summary.operations).toBe(10);
  expect(packet.summary.signoff.assessment).toBe('follow_up');
  expect(md).toContain('Signed as follow up');
  expect(md).toContain('10 entries');
  for (const raw of [json, md])
    for (const text of [
      id,
      desk.accountId,
      'Internal',
      'Sample incident',
      'example.test',
      'Operator',
    ])
      expect(raw).not.toContain(text);
  await expect(history).toContainText('Markdown handoff prepared with 10 entries.');
  await desk.app`insert into case_notes(case_id,body,author_kind) values(${id},'Subsequent development','system')`;
  await button('Refresh history').click();
  await expect(history).toContainText('One change since signoff.');
  await fits(page);
});

test('recovers from failed reads and writes, new evidence during review and stale downloads', async ({
  page,
  desk,
}) => {
  const id = await openCase(desk.app);
  const { history, button, entries, assessment, brief, sign, modal } = panel(page);
  const gate = Promise.withResolvers<void>();
  await page.route(
    '**/capabilities/timeline.list',
    async (route) => {
      await gate.promise;
      await route.abort('failed');
    },
    { times: 1 }
  );
  try {
    await page.goto(desk.origin + '/cases/' + id);
    await expect(history).toContainText('Loading case history...');
    await expect(button('Refresh history')).toBeDisabled();
  } finally {
    gate.resolve();
  }
  await expect(history.getByRole('alert')).toBeVisible();
  await button('Refresh history').click();
  await expect(entries).toContainText('Case opened');
  await button('Write conclusion').click();
  await assessment.selectOption('expected');
  await brief.fill('Sample observation');
  await page.route('**/capabilities/timeline.conclude', (route) => route.abort('failed'), {
    times: 1,
  });
  await sign.click();
  await expect(modal.getByRole('alert')).toBeVisible();
  await expect(brief).toHaveValue('Sample observation');
  await desk.app`insert into case_notes(case_id,body,author_kind) values(${id},'New development','system')`;
  await sign.click();
  await expect(history).toContainText('Your draft is still here.');
  await expect(button('Continue conclusion')).toBeDisabled();
  await expect(button('Download Markdown')).toBeDisabled();
  await button('Refresh history').click();
  await expect(entries).toContainText('Note added');
  await button('Continue conclusion').click();
  await expect(assessment).toHaveValue('expected');
  await expect(brief).toHaveValue('Sample observation');
  await brief.fill('Revised after reviewing the new note.');
  await sign.click();
  await expect(history).toContainText('Revised after reviewing the new note.');
  await page.route('**/capabilities/timeline.export', (route) => route.abort('failed'), {
    times: 1,
  });
  await button('Download JSON').click();
  await expect(history.getByRole('alert')).toBeVisible();
  await desk.app`update cases set severity='critical',updated_at=now() where id=${id}`;
  await button('Download Markdown').click();
  await expect(history).toContainText('History changed.');
  await expect(button('Download JSON')).toBeDisabled();
  await button('Refresh history').click();
  await expect(entries).toContainText('Severity medium to critical');
  const updated = await download(page, 'Markdown');
  expect(updated).toContain('critical severity');
  expect(updated).toContain('One later change needs review.');
  expect(await desk.app`select id from case_conclusions`).toHaveLength(1);
});

test('preserves paging and explains the limit when a complete download would be too large', async ({
  page,
  desk,
}) => {
  const id = await openCase(desk.app);
  await desk.owner`insert into case_transitions(case_id,record_id,category,at,state,reconstructed)
    select ${id},gen_random_uuid(),'task',now(),'pending',true from generate_series(1,2000)`;
  await page.goto(desk.origin + '/cases/' + id);
  const { history, button, filter } = panel(page);
  await expect(history).toContainText('2000 reconstructed entries');
  await expect(history).toContainText('Partial downloads are disabled.');
  await expect(button('Download JSON')).toBeDisabled();
  await expect(button('Download Markdown')).toBeDisabled();
  await button('Later entries').click();
  await expect(button('Earlier entries')).toBeEnabled();
  await filter.selectOption('case');
  await expect(history.getByRole('listitem')).toHaveCount(1);
  await expect(button('Download JSON')).toBeDisabled();
  await fits(page);
});

test('keeps handoff actions unavailable through both reads after a checklist change', async ({
  page,
  desk,
}) => {
  const id = await openCase(desk.app);
  await desk.app`insert into playbook_tasks(case_id,position,title,created_at,updated_at,updated_by_kind)
    select ${id},n,'Earlier review '||n,now(),now(),'system' from generate_series(1,6)n`;
  const { history, button, filter, entries, modal, brief, assessment, sign } = panel(page);
  await page.goto(desk.origin + '/cases/' + id);
  await filter.selectOption('tasks');
  await expect(entries.getByRole('listitem')).toHaveCount(5);
  await expect(button('Later entries')).toBeEnabled();
  await expect(button('Start case review')).toBeEnabled();
  const write = button('Write conclusion');
  await expect(write).toBeEnabled();

  const caseRead = Promise.withResolvers<void>();
  const historyRead = Promise.withResolvers<void>();
  for (const [name, gate] of [
    ['cases.get', caseRead],
    ['timeline.list', historyRead],
  ] as const) {
    await page.route(
      '**/capabilities/' + name,
      async (route) => {
        await gate.promise;
        await route.continue();
      },
      { times: 1 }
    );
  }
  async function checkPending() {
    await expect(write).toBeDisabled();
    await expect(history.getByRole('status')).toContainText('Loading case history');
    await expect(filter).toBeDisabled();
    for (const name of [
      'Refresh history',
      'Earlier entries',
      'Later entries',
      'Download JSON',
      'Download Markdown',
    ])
      await expect(button(name)).toBeDisabled();
  }
  try {
    const nextCase = page.waitForRequest('**/capabilities/cases.get');
    await button('Start case review').press('Enter');
    await nextCase;
    await expect(page.getByText('Case review started.')).toBeVisible();
    await checkPending();
    const nextPage = page.waitForRequest('**/capabilities/timeline.list');
    caseRead.resolve();
    await nextPage;
    await checkPending();
  } finally {
    caseRead.resolve();
    historyRead.resolve();
  }
  await expect(filter).toBeEnabled();
  await expect(filter).toHaveValue('tasks');
  await expect(history).toContainText('0 of 9');
  await expect(entries.getByRole('listitem')).toHaveCount(5);
  await button('Later entries').click();
  await expect(entries).toContainText('Manual checklist started');
  await expect(button('Download JSON')).toBeEnabled();
  await expect(button('Download Markdown')).toBeEnabled();
  await write.press('Enter');
  await assessment.selectOption('follow_up');
  await brief.fill('Review the new tasks together.');
  await sign.press('Enter');
  await expect(modal).toHaveCount(0);
  await expect(history).toContainText('Review the new tasks together.');
  await fits(page);
});

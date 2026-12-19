import { readFile } from 'node:fs/promises';
import type { Page } from '@playwright/test';
import { test, expect } from './desk.js';

const csf = 'NIST CSF 2.0';
const other = 'NIST SP 800-53 Rev. 5';
const path = (name: string) => '**/api/v1/capabilities/controls.' + name;
const ui = (page: Page) => ({
  button: (name: string) => page.getByRole('button', { name, exact: true }),
  row: page.getByRole('button', { name: /ID\.AM-02/ }),
  heading: page.getByRole('heading', { level: 1, name: 'Control evidence' }),
  region: page.getByRole('region', { name: 'Evidence for ID.AM-02' }),
  modal: page.getByRole('dialog'),
  framework: page.getByRole('combobox', { name: 'Framework' }),
  search: page.getByRole('searchbox', { name: 'Search controls' }),
  owner: page.getByRole('combobox', { name: 'Control owner' }),
  reference: page.getByLabel('Evidence reference'),
  summary: page.getByLabel('What does this show?'),
  expiry: page.getByLabel('Valid through (UTC)'),
  note: page.getByLabel('Review note', { exact: true }),
});
async function checkLayout(page: Page) {
  const fits = await page.evaluate(
    () =>
      document.documentElement.scrollWidth <= innerWidth + 1 &&
      [...document.querySelectorAll('dialog[open]')].every(
        (d) => d.scrollWidth <= d.clientWidth + 1
      )
  );
  expect(fits).toBe(true);
}
async function download(page: Page) {
  const [file] = await Promise.all([
    page.waitForEvent('download'),
    ui(page).button('Download packet').click(),
  ]);
  expect(file.suggestedFilename()).toMatch(/^controls-nist-csf-2-0-\d{4}-\d{2}-\d{2}\.json$/);
  return readFile(await file.path(), 'utf8');
}

test('reports entry, framework, empty history, keyboard search and owner changes', async ({
  page,
  desk,
}) => {
  const { button, row, heading, region, modal, framework, search, owner } = ui(page);
  await desk.owner`insert into accounts(email,display_name,role)
    select 'candidate'||n||'@example.test','Candidate '||n,'member' from generate_series(1,27)n`;
  await page.goto(desk.origin + '/reports');
  await page.getByRole('combobox', { name: 'Period' }).selectOption('180');
  const open = page.getByRole('link', { name: 'Open control register' });
  await expect(open).toBeVisible();
  await page.emulateMedia({ media: 'print' });
  await expect(open).toBeHidden();
  await page.emulateMedia({ media: 'screen' });
  await open.click();
  await expect(heading).toBeVisible();
  await expect(framework).toHaveValue(csf);
  await checkLayout(page);
  await framework.selectOption(other);
  await expect(button('Download packet')).toBeEnabled();
  await page.getByRole('button', { name: /CP-9/ }).click();
  await expect(page.getByText('No mapped check in Reports.')).toBeVisible();
  await page.reload();
  await expect(framework).toHaveValue(other);
  await expect(page.getByText('No mapped check in Reports.')).toBeVisible();
  await button('History').click();
  await expect(modal).toContainText('No changes recorded yet.');
  await button('Close').click();
  await framework.selectOption(csf);
  await search.fill('missing item');
  await expect(page.getByText('No controls match this search.')).toBeVisible();
  await button('Clear search').click();
  await expect(search).toBeFocused();
  await search.fill('component');
  await expect(row).toBeVisible();
  await button('Clear search').click();
  await row.focus();
  await row.press('Enter');
  await expect(region).toBeVisible();
  await button('Assign owner').click();
  await expect(modal).toContainText('Showing 25 matches.');
  await expect(button('Save owner')).toBeDisabled();
  const lookup = page.getByRole('searchbox', { name: 'Find a team member' });
  await lookup.fill('absent');
  await expect(modal).toContainText('No active accounts match.');
  await lookup.fill('Candidate 27');
  await owner.selectOption({ label: 'Candidate 27' });
  await page.screenshot({ path: test.info().outputPath('owner.png') });
  await checkLayout(page);
  await button('Save owner').click();
  await expect(row).toContainText('Candidate 27');
  await search.fill('candidate 27');
  await expect(row).toBeVisible();
  await button('Clear search').click();
  await button('Change owner').click();
  await lookup.fill('Operator');
  await owner.selectOption({ label: 'Operator' });
  await button('Save owner').click();
  await expect(row).toContainText('Operator');
  await button('Change owner').click();
  await owner.selectOption('none');
  await button('Save owner').click();
  await expect(row).toContainText('Unassigned');
  await button('History').click();
  await expect(modal).toContainText('Assigned to Candidate 27');
  await expect(modal).toContainText('Assigned to Operator');
  await expect(modal).toContainText('Unassigned');
  await page.keyboard.press('Escape');
  await expect(button('History')).toBeFocused();
  await row.click();
  await expect(region).toHaveCount(0);
  await page.goBack();
  await expect(page.getByRole('combobox', { name: 'Period' })).toHaveValue('180');
  await page.goForward();
  await expect(heading).toBeVisible();
  await page.getByRole('link', { name: 'operations reports' }).click();
  await expect(page).toHaveURL(/\/reports$/);
});

test('evidence through approval, change request, correction and expiry with complete packet and read-only access', async ({
  page,
  desk,
}) => {
  const { button, row, region, modal, reference, summary, expiry, note, search } = ui(page);
  await page.goto(desk.origin + '/controls');
  await row.click();
  await button('Add evidence').click();
  await expect(button('Save evidence')).toBeDisabled();
  await reference.fill('Invalid?');
  await expect(modal.getByRole('alert')).toContainText('Start with a letter');
  await reference.fill('Review 14');
  await summary.fill('Compared the inventory with the release.');
  await expiry.fill('2000-01-01');
  await button('Save evidence').click();
  await expect(modal).toBeVisible();
  const max = await expiry.getAttribute('max');
  if (!max) throw new Error('Expected expiry limit');
  await expiry.fill(max);
  await checkLayout(page);
  await button('Save evidence').click();
  await expect(region.getByText('Awaiting review', { exact: true })).toBeVisible();
  await button('Add evidence').click();
  await reference.fill('review 14');
  await expect(modal.getByRole('alert')).toContainText('already has');
  await button('Cancel').click();
  await button('Review').click();
  await expect(button('Approve evidence')).toBeDisabled();
  const decision = modal.getByRole('combobox', { name: 'Decision' });
  await decision.selectOption('return');
  await expect(button('Request changes')).toBeDisabled();
  await decision.selectOption('approve');
  await note.fill('Approved for this release.');
  await button('Approve evidence').click();
  await expect(region).toContainText('Approved for this release.');
  await button('Request changes').click();
  await note.fill('Include the component list.');
  await modal.getByRole('button', { name: 'Request changes' }).click();
  await expect(region.getByText('Changes requested', { exact: true })).toBeVisible();
  await button('Correct').click();
  await expect(reference).toHaveValue('Review 14');
  await expect(button('Save correction')).toBeDisabled();
  await reference.fill('Review 15');
  await summary.fill('Updated <component> list.');
  await button('Save correction').click();
  await expect(region).toContainText('Awaiting review');
  await expect(region).not.toContainText('Include the component list.');
  await button('Review').click();
  await note.fill('Corrected record checked.');
  await page.screenshot({ path: test.info().outputPath('review.png') });
  await button('Approve evidence').click();
  await expect(region).toContainText('Corrected record checked.');
  await page.screenshot({ path: test.info().outputPath('approved.png'), fullPage: true });
  await button('Expire').click();
  await expect(button('Expire now')).toBeDisabled();
  await note.fill('Superseded reference.');
  await button('Expire now').click();
  await expect(region.getByText('Expired', { exact: true })).toBeVisible();
  await expect(button('Review')).toHaveCount(0);
  await page.reload();
  await expect(region).toContainText('Superseded reference.');
  await button('History').click();
  await expect(modal).toContainText('Revision 6');
  await expect(modal).toContainText('Include the component list.');
  await button('Next page').click();
  await expect(modal).toContainText('Revision 1');
  await button('Previous page').click();
  await expect(modal).toContainText('Revision 6');
  await checkLayout(page);
  await button('Close').click();
  await search.fill('Review 15');
  await expect(row).toBeVisible();
  const packet = await download(page);
  expect(packet).toContain('RC.RP-03');
  expect(packet).toContain('Review 15');
  expect(packet).not.toContain('Review 14');
  expect(packet).toContain('Superseded reference.');
  expect(packet).toContain('"status": "expired"');
  expect(packet).not.toContain(desk.accountId);
  expect(packet).not.toContain('@example.test');
  await button('Correct').click();
  await reference.fill('Review 16');
  await button('Save correction').click();
  await expect(region).toContainText('Review 16');
  await expect(search).toHaveValue('');
  await expect(page.getByText(/Search cleared to show/)).toBeVisible();
  await expect(row).toBeFocused();
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.reload();
  await expect(page.getByText(/Read only\. Administrators/)).toBeVisible();
  await expect(region).toContainText('Review 16');
  for (const title of ['Assign owner', 'Add evidence', 'Correct', 'Review', 'Expire'])
    await expect(button(title)).toHaveCount(0);
  await button('History').click();
  await expect(modal).toContainText('Revision 7');
  await button('Close').click();
  expect(await download(page)).toContain('Review 16');
  const response = await page.request.post(desk.origin + '/api/v1/capabilities/controls.update', {
    headers: { origin: desk.origin },
    data: {
      framework: csf,
      control_id: 'ID.AM-02',
      revision: 7,
      action: 'assign',
      owner_account_id: desk.accountId,
    },
  });
  expect(response.status()).toBe(403);
  await checkLayout(page);
});

test('loading, retry, stale edits, lost access and export failure do not commit unreviewed changes', async ({
  page,
  desk,
}) => {
  const { button, row, modal, reference, summary, region } = ui(page);
  let ready = () => {};
  const wait = new Promise<void>((resolve) => {
    ready = resolve;
  });
  await page.route(
    path('register'),
    async (route) => {
      await wait;
      await route.fulfill({ status: 403, json: { error: { code: 'forbidden' } } });
    },
    { times: 1 }
  );
  await page.goto(desk.origin + '/controls', { waitUntil: 'domcontentloaded' });
  await expect(page.getByText('Loading controls...')).toBeVisible();
  await expect(button('Download packet')).toBeDisabled();
  ready();
  await expect(page.getByRole('alert')).toContainText('not allowed');
  await button('Retry').click();
  await row.click();
  await page.route(path('history'), (route) => route.abort(), { times: 1 });
  await button('History').click();
  await expect(modal.getByRole('alert')).toBeVisible();
  await button('Retry').click();
  await expect(modal).toContainText('No changes');
  await button('Close').click();
  await page.route(path('owners'), (route) => route.abort(), { times: 1 });
  await button('Assign owner').click();
  await expect(modal.getByRole('alert')).toBeVisible();
  await button('Retry').click();
  await expect(modal).toContainText('Operator');
  await button('Cancel').click();
  await button('Add evidence').click();
  await reference.fill('Record 7');
  await summary.fill('Inventory note');
  await desk.owner`insert into control_changes(framework,control_id,revision,slot,action,actor_id,owner_account_id,at)
    values(${csf},'ID.AM-02',1,0,'assign',${desk.accountId},${desk.accountId},now())`;
  await button('Save evidence').click();
  await expect(modal.getByRole('alert')).toContainText('changed');
  await button('Reload control').click();
  await expect(row).toContainText('Operator');
  await expect(region).not.toContainText('Record 7');
  await page.route(path('packet'), (route) => route.abort(), { times: 1 });
  await button('Download packet').click();
  await expect(page.getByRole('alert')).toBeVisible();
  expect(await download(page)).toContain(csf);
  await expect(page.getByRole('alert')).toHaveCount(0);
  await page.route(path('register'), (route) => route.abort(), { times: 1 });
  await button('Refresh').click();
  await expect(page.getByRole('alert')).toBeVisible();
  await expect(button('Download packet')).toBeDisabled();
  await expect(row).toHaveCount(0);
  await button('Retry').click();
  await button('Add evidence').click();
  await reference.fill('Record 8');
  await summary.fill('A later note');
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await button('Save evidence').click();
  await expect(modal.getByRole('alert')).toContainText('not allowed');
  await button('Reload control').click();
  await expect(page.getByText(/Read only\./)).toBeVisible();
  expect(await desk.app`select revision from control_changes`).toEqual([{ revision: 1 }]);
  await checkLayout(page);
});

test('five evidence slots, UTC expiry, long labels and compact layout in dark mode', async ({
  page,
  desk,
}) => {
  const { button, region, row, modal, reference } = ui(page);
  await desk.owner`insert into control_changes(framework,control_id,revision,slot,action,actor_id,reference,summary,at,expires_at)
    select ${csf},'ID.AM-02',n,n,'submit',${desk.accountId},repeat('R',95)||n,
      repeat('A',300),now()-interval '5 days',case when n=1 then now()-interval '1 day' else now()+interval '89 days' end
      from generate_series(1,5)n`;
  await page.emulateMedia({ colorScheme: 'dark' });
  await page.goto(desk.origin + '/controls');
  await row.click();
  await expect(button('Add evidence')).toBeDisabled();
  await expect(region).toContainText('All five references');
  await expect(region.getByText('Expired', { exact: true })).toBeVisible();
  await expect(region.getByText('Awaiting review', { exact: true })).toHaveCount(4);
  await checkLayout(page);
  await region.getByRole('button', { name: 'Correct' }).first().click();
  await expect(modal).toContainText('Saving a correction');
  await expect(reference).toHaveValue('R'.repeat(95) + '1');
  await checkLayout(page);
  await page.keyboard.press('Escape');
  await region.getByRole('button', { name: 'Review' }).first().click();
  await expect(modal).toContainText('R'.repeat(95) + '2');
  await checkLayout(page);
  await button('Cancel').click();
});

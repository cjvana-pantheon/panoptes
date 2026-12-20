import { randomUUID } from 'node:crypto';
import type { Page } from '@playwright/test';
import { test, expect } from './desk.js';
import { responseCycle } from '../apps/worker/src/response.js';

function controls(page: Page) {
  const modal = page.getByRole('dialog');
  const queue = page.getByRole('list', { name: 'Responses' });
  const create = page.getByRole('button', { name: 'New proposal' });
  const save = modal.getByRole('button', { name: 'Save proposal' });
  const review = queue.getByRole('button', { name: /^Review / });
  const approve = modal.getByRole('button', { name: 'Approve once' });
  async function draft(target: string, source = 'manual-staging') {
    await create.click();
    await modal.getByLabel('Source', { exact: true }).selectOption(source);
    await modal.getByLabel('Action', { exact: true }).selectOption('review_access');
    await modal.getByLabel('Target ID').fill(target);
    await modal.getByLabel('Reason').fill('Confirm the current owner.');
  }
  return { modal, queue, create, save, review, approve, draft };
}

test('records a production handoff and preserves the evidence across reload', async ({
  page,
  desk,
}) => {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.name));
  await page.goto(desk.origin + '/response');
  const { modal, queue, create, save, review, approve, draft } = controls(page);
  await expect(page.getByText('No responses have been proposed.')).toBeVisible();
  await create.click();
  await expect(save).toBeDisabled();
  await page.keyboard.press('Escape');
  await expect(create).toBeFocused();
  await draft('not an identifier', 'manual-production');
  await expect(save).toBeDisabled();
  await modal.getByLabel('Target ID').fill('account-204');
  await expect(modal.getByLabel('Case (optional)')).toHaveValue('');
  await save.click();
  await expect(queue).toContainText('Awaiting approval');
  await review.click();
  await expect(modal).toContainText('Production / manual-production');
  await expect(modal).toContainText('Confirm the current owner.');
  const typed = modal.getByLabel('Type manual-production to approve');
  await expect(approve).toBeDisabled();
  await typed.fill('manual-staging');
  await expect(approve).toBeDisabled();
  await typed.fill('manual-production');
  await approve.click();
  await expect(queue).toContainText('Awaiting outcome');
  await page.reload();
  await queue.getByRole('button', { name: /^Record outcome / }).click();
  const record = modal.getByRole('button', { name: 'Record outcome' });
  await expect(record).toBeDisabled();
  await modal.getByLabel('Outcome', { exact: true }).selectOption('no_change');
  await expect(record).toBeDisabled();
  await modal.getByLabel('Operator evidence').fill('Reviewed in the change record.');
  await record.click();
  await expect(queue).toContainText('No change');
  await page.reload();
  await queue.getByRole('button', { name: /^Details / }).click();
  await expect(modal).toContainText('Reviewed in the change record.');
  await modal.getByRole('button', { name: 'Close' }).click();
  expect(await desk.app`select state,approved_by_account_id from response_actions`).toEqual([
    { state: 'no_change', approved_by_account_id: desk.accountId },
  ]);
  expect(
    await desk.app`select count(*)::int as n from audit_log where capability='response.approve' and outcome='ok'`
  ).toEqual([{ n: 1 }]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
    true
  );
  expect(errors).toEqual([]);
});

test('guards against duplicate proposals and confirms a rejection on the single response route', async ({
  page,
  desk,
}) => {
  await page.goto(desk.origin + '/response');
  const { modal, queue, save, review, draft } = controls(page);
  await draft('asset-20');
  await modal.getByRole('button', { name: 'Cancel' }).click();
  await expect(modal).toHaveCount(0);
  await draft('asset-20');
  await save.click();
  await expect(queue).toContainText('asset-20');
  await draft('asset-20');
  await save.click();
  await expect(page.getByText(/This task already has an open proposal/)).toBeVisible();
  await page.getByRole('link', { name: 'View existing' }).click();
  await expect(page).toHaveURL(/\/response\/[a-f0-9-]+$/);
  await expect(queue.getByRole('listitem')).toHaveCount(1);
  await review.click();
  await modal.getByRole('button', { name: 'Cancel' }).click();
  await review.click();
  await modal.getByRole('button', { name: 'Reject' }).click();
  await expect(queue).toContainText('Rejected');
  await page.reload();
  await expect(queue).toContainText('Rejected');
  await page.getByRole('link', { name: 'All responses' }).click();
  await page.getByLabel('Response status').selectOption('proposed');
  await expect(page.getByText('No responses have this status.')).toBeVisible();
  await page.getByLabel('Response status').selectOption('rejected');
  await expect(queue).toContainText('Rejected');
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await expect(queue).toContainText('asset-20');
  await page.goto(desk.origin + '/response/' + randomUUID());
  await expect(page.getByText('No response was found for this ID.')).toBeVisible();
});

test('handles temporary request failures, busy submission and a lost administrator role', async ({
  page,
  desk,
}) => {
  const read = Promise.withResolvers<void>();
  await page.route(
    '**/capabilities/response.list',
    async (route) => {
      await read.promise;
      await route.abort('failed');
    },
    { times: 1 }
  );
  await page.goto(desk.origin + '/response');
  await expect(page.getByText('Loading responses...')).toBeVisible();
  read.resolve();
  await expect(page.getByRole('alert')).toBeVisible();
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await expect(page.getByText('No responses have been proposed.')).toBeVisible();
  const { modal, queue, create, save, review, approve, draft } = controls(page);
  await draft('account-400');
  await page.route(
    '**/capabilities/response.propose',
    (route) => route.fulfill({ status: 404, json: { error: { code: 'not_found' } } }),
    { times: 1 }
  );
  await save.click();
  await expect(modal.getByRole('alert')).toBeVisible();
  const pending = Promise.withResolvers<void>();
  await page.route(
    '**/capabilities/response.propose',
    async (route) => {
      await pending.promise;
      await route.continue();
    },
    { times: 1 }
  );
  await save.click();
  await expect(modal.getByRole('button', { name: 'Saving...' })).toBeDisabled();
  await page.keyboard.press('Escape');
  await expect(modal).toBeVisible();
  pending.resolve();
  await review.click();
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await approve.click();
  await expect(modal.getByRole('alert')).toBeVisible();
  await page.reload();
  await expect(queue).toContainText('account-400');
  await expect(create).toHaveCount(0);
  await expect(review).toHaveCount(0);
  await queue.getByRole('button', { name: /^Details / }).click();
  await expect(approve).toHaveCount(0);
  await expect(modal.getByRole('button', { name: 'Reject' })).toHaveCount(0);
  await expect(modal).toContainText('Awaiting approval');
});

test('pages with the keyboard and opens related cases from both the queue and review', async ({
  page,
  desk,
}) => {
  const caseId = randomUUID();
  await desk.app`insert into cases(id,title,severity,written_by_kind) values(${caseId},'Example case','medium','system')`;
  for (let i = 0; i < 26; i++) {
    const result = await page.request.post(desk.origin + '/api/v1/capabilities/response.propose', {
      headers: { origin: desk.origin },
      data: {
        source: 'manual-staging',
        action: 'notify_owner',
        target_id: 'review-' + i,
        case_id: caseId,
        reason: 'Confirm ownership.',
      },
    });
    expect(result.ok()).toBe(true);
  }
  const { queue, modal, review } = controls(page);
  await page.goto(desk.origin + '/response');
  await expect(queue).toContainText('review-25');
  await page.getByRole('button', { name: 'Next page' }).press('Enter');
  await expect(queue).toContainText('review-0');
  await page.getByRole('button', { name: 'Previous page' }).click();
  await expect(queue).toContainText('review-25');
  await queue
    .getByRole('link', { name: 'Case ' + caseId.slice(0, 8) })
    .first()
    .click();
  await expect(page).toHaveURL(desk.origin + '/cases/' + caseId);
  await page.goBack();
  await review.first().click();
  await modal.getByRole('link', { name: caseId }).click();
  await expect(page).toHaveURL(desk.origin + '/cases/' + caseId);
});

test('the worker closes an expired manual approval without performing or recording any work', async ({
  page,
  desk,
}) => {
  await page.goto(desk.origin + '/response');
  const { queue, modal, draft, save, review, approve } = controls(page);
  await draft('issue-417');
  await save.click();
  await review.click();
  await approve.click();
  await expect(queue).toContainText('Awaiting outcome');
  await responseCycle(desk.app, new Date(Date.now() + 11 * 60_000));
  await page.reload();
  await page.getByLabel('Response status').selectOption('expired');
  await expect(queue).toContainText('Expired');
  await queue.getByRole('button', { name: /^Details / }).click();
  await expect(modal.getByRole('button', { name: 'Record outcome' })).toHaveCount(0);
  expect(await desk.app`select state,started_at,result from response_actions`).toEqual([
    { state: 'expired', started_at: null, result: null },
  ]);
  expect(
    await desk.app`select count(*)::int as n from audit_log where capability='response.expire'`
  ).toEqual([{ n: 1 }]);
});

test('opens a prefilled draft from a case without silently creating a proposal', async ({
  page,
  desk,
}) => {
  const id = randomUUID();
  await desk.app`insert into cases(id,title,severity,written_by_kind) values (${id},'Handoff example','medium','system')`;
  await page.goto(desk.origin + '/cases/' + id);
  await page.getByRole('button', { name: 'Prepare response' }).click();
  await expect(page).toHaveURL(desk.origin + '/response');
  const { modal, queue, create, save } = controls(page);
  await expect(modal.getByLabel('Case (optional)')).toHaveValue(id);
  await expect(save).toBeDisabled();
  await modal.getByRole('button', { name: 'Cancel' }).click();
  await expect(page.getByText('No proposals are linked to this case.')).toBeVisible();
  expect(await desk.app`select count(*)::int as n from response_actions`).toEqual([{ n: 0 }]);
  await create.click();
  await expect(modal.getByLabel('Case (optional)')).toHaveValue(id);
  await modal.getByLabel('Source').selectOption('manual-staging');
  await modal.getByLabel('Action', { exact: true }).selectOption('preserve_evidence');
  await modal.getByLabel('Target ID').fill(id);
  await modal.getByLabel('Reason').fill('Preserve the case review reference.');
  await save.click();
  await expect(queue).toContainText('Preserve evidence');
  expect(await desk.app`select case_id,state from response_actions`).toEqual([
    { case_id: id, state: 'proposed' },
  ]);
  await page.getByRole('button', { name: 'All responses' }).click();
  await expect(page.getByRole('button', { name: 'All responses' })).toHaveCount(0);
  await expect(queue).toContainText('Preserve evidence');
});

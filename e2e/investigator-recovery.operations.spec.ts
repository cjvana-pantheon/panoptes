import { assignmentSchema } from '@panoptes/core/investigator';
import type { Page } from '@playwright/test';
import { test, expect } from './desk.js';
import { call, defaultUsage, human, pairFixture, seedCase } from './investigator-fixture.js';

const earlier = (minutes: number) => new Date(Date.now() - 60_000 * minutes);
const fits = (page: Page) =>
  page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth);

test('a member sees three failures, retries the case once and keeps a paused connection idle', async ({
  page,
  desk,
}) => {
  const { app, accountId, owner } = desk;
  await owner`update accounts set role='member' where id=${accountId}`;
  const { actor, revision } = await pairFixture(app, accountId, earlier(20));
  const id = await seedCase(app, 'Review activity', earlier(19));
  const analysis = page.getByRole('region', { name: 'Analysis', exact: true });
  const request = analysis.getByRole('button', { name: 'Request investigation' });
  const recent = page.getByRole('region', { name: 'Recent cases' });
  const manual = 'Manual retry required.';
  for (const n of [13, 7, 1]) {
    const at = earlier(n);
    const task = assignmentSchema.parse(await call(app, actor, 'take', { revision }, at));
    await call(app, actor, 'finish', { id: task.id, failure: 'timeout' }, at);
  }
  await call(app, human(accountId), 'configure', {
    ...defaultUsage,
    revision,
    enabled: false,
  });
  await page.goto(desk.origin + '/investigations');
  await expect(recent).toContainText('0 queued cases · 1 case needs manual retry');
  const latest = recent.getByRole('article').filter({ hasText: manual });
  await expect(latest).toHaveCount(1);
  await expect(latest).toContainText('Timeout. No draft was saved.');
  await expect(recent).not.toContainText(/expired/i);
  expect(await fits(page)).toBe(true);
  await recent.getByLabel('Awaiting decision only').check();
  await expect(recent).toContainText('No drafts need a decision.');
  await expect(recent).toContainText('1 case needs manual retry');
  await recent.getByRole('button', { name: 'Show all runs' }).click();
  await latest.getByRole('link').click();
  await expect(page).toHaveURL(desk.origin + '/cases/' + id);
  await expect(analysis).toContainText('Last attempt failed (timeout).');
  await expect(analysis).toContainText(manual);
  await expect(analysis).not.toContainText(/expired|Waiting for an analysis session/);
  expect(await fits(page)).toBe(true);
  await page.route(
    '**/api/v1/capabilities/investigator.request',
    (r) => r.fulfill({ status: 503, json: { error: { code: 'internal' } } }),
    { times: 1 }
  );
  await request.press('Enter');
  await expect(analysis.getByRole('alert')).toBeVisible();
  await expect(analysis).toContainText(manual);
  await request.press('Space');
  await expect(analysis).toContainText('Investigation queued.');
  await expect(analysis).toContainText('Waiting for an analysis session.');
  await expect(analysis).not.toContainText(manual);
  await request.click();
  await expect(analysis).toContainText('An investigation is already queued or running.');
  await page.reload();
  await expect(analysis).toContainText('Waiting for an analysis session.');
  await expect(analysis).not.toContainText(manual);
  expect(await call(app, actor, 'take', { revision: revision + 1 })).toBeNull();
  expect(await app`select id from investigator_runs`).toHaveLength(3);
  expect(await app`select id from analysis_items where state='queued'`).toHaveLength(1);
  await analysis.getByRole('link', { name: 'Review drafts' }).click();
  await expect(recent).toContainText('1 queued case');
  await expect(recent).not.toContainText(/manual retry/i);
  await expect(recent.getByRole('article')).toHaveCount(3);
});

test('a delayed failure and an expired final reservation have distinct feedback', async ({
  desk,
  page,
}) => {
  const { app, accountId } = desk;
  const { actor, revision } = await pairFixture(app, accountId, earlier(25));
  const id = await seedCase(app, 'Review reservation', earlier(24));
  const analysis = page.getByRole('region', { name: 'Analysis', exact: true });
  for (const n of [21, 15, 9]) await call(app, actor, 'take', { revision }, earlier(n));
  await page.goto(desk.origin + '/investigations');
  const recent = page.getByRole('region', { name: 'Recent cases' });
  const latest = recent.getByRole('article').filter({ hasText: 'Manual retry required.' });
  await expect(latest).toContainText('The reservation expired before a draft was saved.');
  await latest.getByRole('link').click();
  await expect(analysis).toContainText('The last reservation expired.');
  await expect(analysis).not.toContainText(/Last attempt failed/);
  await analysis.getByRole('button', { name: 'Request investigation' }).click();
  await expect(analysis).toContainText('Waiting for an analysis session.');
  const current = assignmentSchema.parse(await call(app, actor, 'take', { revision }));
  await page.reload();
  await expect(analysis).toContainText('Claimed by');
  await call(app, actor, 'finish', { id: current.id, failure: 'unavailable' });
  await page.reload();
  await expect(analysis).toContainText('Last attempt failed (unavailable).');
  await expect(analysis).toContainText('Queued for another attempt after a five-minute delay.');
  await expect(analysis).not.toContainText(/expired|Manual retry required/);
  await app`update cases set status='closed',closed_at=now() where id=${id}`;
  await page.reload();
  await expect(analysis).toContainText('This case is closed.');
  await expect(analysis.getByRole('button', { name: 'Request investigation' })).toHaveCount(0);
  await page.goto(desk.origin + '/investigations');
  await expect(recent).toContainText('0 queued cases');
  await expect(recent).not.toContainText(/manual retry/i);
});

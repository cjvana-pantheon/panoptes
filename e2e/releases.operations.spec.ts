import type { Page } from '@playwright/test';
import { z } from 'zod';
import { expect, test } from './desk.js';

const scope = { repository: 'demo/shop', workspace: 'apps/store', branch: 'release' };
const candidate = 'b'.repeat(40);
const baseline = 'a'.repeat(40);
const draft = {
  ...scope,
  baseline_sha: baseline,
  baseline_branch: 'main',
  threshold: 'high',
  previous_id: null,
  streams: [{ format: 'issues', channel: 'Forms' }],
};
const one = (rule: string, severity = 'high') => ({
  rule,
  severity,
  path: 'src/Checkout.tsx',
  line: 14,
});
const issues = (...rows: unknown[]) => ({ format: 'issues-v1', tool: 'Forms', issues: rows });
const field = (page: Page, name: string) => page.getByLabel(name, { exact: true });
const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true });
const dialog = (page: Page, name: string) => page.getByRole('dialog', { name, exact: true });
const region = (page: Page, name: string) => page.getByRole('region', { name, exact: true });

function client(page: Page, origin: string) {
  async function call(method: string, data: object) {
    const r = await page.request.post(origin + '/api/v1/capabilities/' + method, {
      headers: { origin },
      data,
    });
    expect(r.ok(), method).toBe(true);
    return z.object({ result: z.record(z.string(), z.unknown()) }).parse(await r.json()).result;
  }
  return {
    async submit(report: object, prior: boolean, channel?: string, sha = candidate) {
      const input = {
        ...scope,
        branch: prior ? 'main' : 'release',
        commit_sha: prior ? baseline : sha,
        channel,
        report: JSON.stringify(report),
      };
      const { digest } = await call('intake.preview', input);
      return call('intake.apply', { ...input, digest });
    },
    async enable(branch = 'release') {
      const data = { ...draft, branch };
      const { digest } = await call('releases.preview', data);
      return call('releases.activate', { ...data, digest });
    },
    evaluate: () => call('releases.evaluate', { ...scope, version: 1, commit_sha: candidate }),
  };
}
async function pause(page: Page, method: string) {
  const gate = Promise.withResolvers<void>();
  await page.route(
    '**/capabilities/releases.' + method,
    async (route) => {
      await gate.promise;
      await route.continue();
    },
    { times: 1 }
  );
  return gate.resolve;
}
async function fillPolicy(page: Page) {
  await field(page, 'Repository').fill(scope.repository);
  await field(page, 'Workspace folder').fill(scope.workspace);
  await field(page, 'Release branch').fill(scope.branch);
  await field(page, 'Baseline branch').fill('main');
  await field(page, 'Baseline commit SHA').fill(baseline);
  await field(page, 'Channel 1').fill('Forms');
}
async function fits(page: Page) {
  expect(
    await page.evaluate(() =>
      [document.documentElement, ...document.querySelectorAll('dialog[open]')].every(
        (el) => el.scrollWidth <= el.clientWidth + 1
      )
    )
  ).toBe(true);
}

test('an administrator checks the exact baseline, edits required reports, activates a version and retires it', async ({
  page,
  desk,
}) => {
  const api = client(page, desk.origin);
  await page.goto(desk.origin + '/releases');
  await expect(page.getByText(/No policies yet/)).toBeVisible();
  await expect(page.getByText(/No decisions yet/)).toBeVisible();
  await button(page, 'New policy').click();
  await button(page, 'Preview policy').click();
  await expect(field(page, 'Repository')).toBeFocused();
  await fillPolicy(page);
  await field(page, 'Baseline commit SHA').fill('abc');
  await button(page, 'Preview policy').click();
  await expect(dialog(page, 'New release policy').getByRole('alert')).toContainText('40 or 64');
  await field(page, 'Baseline commit SHA').fill(baseline);
  await field(page, 'Format 1').selectOption('cyclonedx');
  await button(page, 'Preview policy').click();
  await expect(dialog(page, 'New release policy')).toContainText('Require at least one');
  await field(page, 'Format 1').selectOption('issues');
  await button(page, 'Add report').click();
  await field(page, 'Channel 2').fill('Forms');
  await button(page, 'Preview policy').click();
  await expect(dialog(page, 'New release policy')).toContainText('must be unique');
  await field(page, 'Format 2').selectOption('sarif');
  await button(page, 'Preview policy').click();
  await expect(dialog(page, 'New release policy')).toContainText('The baseline is incomplete');
  await field(page, 'Format 2').selectOption('cyclonedx');
  await field(page, 'Channel 2').fill('Components');
  await button(page, 'Add report').click();
  await button(page, 'Add report').click();
  await expect(button(page, 'Add report')).toHaveCount(0);
  await button(page, 'Remove report 4').click();
  await button(page, 'Remove report 3').click();
  await button(page, 'Remove report 2').click();
  await api.submit(issues(one('previous')), true);
  const release = await pause(page, 'preview');
  await button(page, 'Preview policy').click();
  try {
    await expect(button(page, 'Checking baseline...')).toBeDisabled();
    await expect(field(page, 'Channel 1')).toBeDisabled();
  } finally {
    release();
  }
  await expect(dialog(page, 'New release policy').getByRole('status')).toBeFocused();
  await expect(button(page, 'Activate version 1')).toBeVisible();
  await field(page, 'Block new findings at or above').selectOption('medium');
  await expect(button(page, 'Activate version 1')).toHaveCount(0);
  await button(page, 'Preview policy').click();
  await fits(page);
  const save = await pause(page, 'activate');
  await button(page, 'Activate version 1').click();
  try {
    await expect(button(page, 'Activating...')).toBeDisabled();
    await expect(button(page, 'Cancel')).toBeDisabled();
  } finally {
    save();
  }
  await expect(page.getByText(/Policy version 1 is active/)).toBeVisible();
  await page.reload();
  const rules = region(page, 'Workspace policies');
  await expect(rules).toContainText('medium and above');
  await button(page, 'Revise').click();
  await expect(field(page, 'Repository')).toHaveAttribute('readonly', '');
  await expect(field(page, 'Baseline commit SHA')).toHaveValue(baseline);
  await field(page, 'Block new findings at or above').selectOption('critical');
  await button(page, 'Preview policy').click();
  await button(page, 'Activate version 2').click();
  await expect(rules).toContainText('critical and above');
  await button(page, 'Retire').click();
  await button(page, 'Cancel').click();
  await expect(button(page, 'Retire')).toBeFocused();
  await button(page, 'Retire').click();
  await button(page, 'Confirm retirement').click();
  await expect(rules).toContainText('Retired');
  await expect(button(page, 'Check commit')).toHaveCount(0);
  await button(page, 'Revise').click();
  await button(page, 'Cancel').click();
  await expect(button(page, 'Revise')).toBeFocused();
  await page.reload();
  await expect(rules).toContainText('Version 3');
  expect(await desk.app`select id from release_policies`).toHaveLength(3);
  await fits(page);
});

test('a member can check a release and inspect both receipts and the existing finding after reload', async ({
  page,
  desk,
}) => {
  const api = client(page, desk.origin);
  await api.submit(issues(one('known'), one('removed')), true);
  await api.enable();
  await api.submit(issues(one('known'), one('new-label'), one('hint', 'low')), false);
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.goto(desk.origin + '/releases');
  await expect(button(page, 'Check commit')).toBeVisible();
  for (const control of ['New policy', 'Revise', 'Retire'])
    await expect(button(page, control)).toHaveCount(0);
  await button(page, 'Check commit').click();
  await button(page, 'Cancel').click();
  await expect(button(page, 'Check commit')).toBeFocused();
  await button(page, 'Check commit').click();
  const input = field(page, 'Candidate commit SHA');
  await input.fill('123');
  await button(page, 'Run check').click();
  await expect(dialog(page, 'Check a commit')).toContainText('40 or 64');
  await input.fill(baseline);
  await button(page, 'Run check').click();
  await expect(dialog(page, 'Check a commit')).toContainText('different commit');
  await input.fill(candidate);
  const save = await pause(page, 'evaluate');
  const read = await pause(page, 'get');
  await button(page, 'Run check').click();
  try {
    await expect(button(page, 'Checking...')).toBeDisabled();
    await expect(input).toBeDisabled();
  } finally {
    save();
  }
  const result = dialog(page, 'Release decision');
  try {
    await expect(result).toContainText('Reading decision...');
  } finally {
    read();
  }
  await expect(result).toContainText('Blocked');
  await expect(result).toContainText('Blocking / New finding');
  await expect(result).toContainText('Below threshold');
  await expect(result).toContainText('In baseline');
  await expect(result).toContainText('Baseline only');
  await fits(page);
  await button(page, 'Candidate receipt').click();
  const receipt = dialog(page, 'Report receipt');
  await expect(receipt).toContainText(candidate);
  await page.keyboard.press('Escape');
  await expect(result).toBeVisible();
  await button(page, 'Baseline receipt').click();
  await expect(receipt).toContainText(baseline);
  await receipt.getByRole('button', { name: 'Close' }).click();
  await result.getByRole('button', { name: 'Close' }).click();
  await expect(button(page, 'Check commit')).toBeFocused();
  await page.reload();
  await button(page, 'View decision').click();
  await result.getByRole('link', { name: 'Forms / new-label' }).click();
  await expect(page.getByRole('heading', { name: 'Forms / new-label' })).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL(desk.origin + '/releases');
  await page.getByRole('main').getByRole('link', { name: 'CI reports' }).click();
  await expect(page).toHaveURL(desk.origin + '/intake');
});

test('reject a stale severity, review the new level and preserve the original blocked decision', async ({
  page,
  desk,
}) => {
  const api = client(page, desk.origin);
  await api.submit(issues(), true);
  await api.enable();
  await api.submit(issues(one('reviewed', 'low')), false, undefined, 'c'.repeat(40));
  const [finding] = await desk.app<{ id: string }[]>`select id from findings`;
  await page.goto(desk.origin + '/findings/' + finding!.id);
  const status = field(page, 'New status');
  const reason = field(page, 'Reason');
  const save = button(page, 'Save status');
  await status.selectOption('false_positive');
  await reason.fill('Checked the low severity report');
  await save.click();
  await expect(page.getByText('false_positive - Checked the low severity report')).toBeVisible();
  await status.selectOption('false_positive');
  await reason.fill('Review in progress');
  await api.submit(issues(one('reviewed', 'critical')), false);
  await save.click();
  await expect(page.getByRole('alert')).toContainText('The severity changed');
  await expect(save).toBeDisabled();
  await button(page, 'Refresh finding').click();
  await expect(page.getByText(/Release checks need a new review at Critical/)).toBeVisible();
  await expect(reason).toHaveValue('Review in progress');
  await expect(status).toHaveValue('');
  await expect(save).toBeDisabled();
  await fits(page);
  await page.goto(desk.origin + '/releases');
  const check = async () => {
    await button(page, 'Check commit').click();
    await field(page, 'Candidate commit SHA').fill(candidate);
    await button(page, 'Run check').click();
  };
  await check();
  const result = dialog(page, 'Release decision');
  await expect(result).toContainText('Blocking / Review this severity');
  await result.getByRole('link', { name: 'Forms / reviewed' }).click();
  await expect(page.getByText('Reviewed severity')).toBeVisible();
  await status.selectOption('false_positive');
  await reason.fill('Checked the critical report');
  await save.click();
  await expect(page.getByText('false_positive - Checked the critical report')).toBeVisible();
  await page.reload();
  await expect(page.getByText(/Release checks need a new review/)).toHaveCount(0);
  await page.goto(desk.origin + '/releases');
  await button(page, 'View decision').click();
  await expect(result).toContainText('Blocked');
  await expect(result).toContainText('Stale / Disposition changed');
  await result.getByRole('button', { name: 'Close' }).click();
  await check();
  await expect(result).toContainText('Pass');
  await expect(result).toContainText('False positive');
  await fits(page);
});
test('missing evidence never passes, a new matching report marks the old decision stale and comparisons page', async ({
  page,
  desk,
}) => {
  const api = client(page, desk.origin);
  await api.submit(issues(), true);
  await api.enable();
  await api.evaluate();
  await page.goto(desk.origin + '/releases');
  await button(page, 'View decision').click();
  const result = dialog(page, 'Release decision');
  await expect(result).toContainText('Incomplete');
  await expect(result).toContainText('Missing report');
  await expect(result).toContainText('No findings in complete report pairs');
  await expect(button(page, 'Candidate receipt')).toHaveCount(0);
  await page.keyboard.press('Escape');
  await api.submit(issues(), false);
  await api.evaluate();
  await button(page, 'Refresh').click();
  const history = region(page, 'Decision history');
  await expect(history).toContainText('Stale / Reports changed');
  await expect(history).toContainText('Pass');
  await api.submit(issues(...Array.from({ length: 13 }, (_, i) => one('row-' + i))), false);
  for (let i = 0; i < 5; i++) await api.evaluate();
  for (let i = 1; i <= 5; i++) await api.enable('release-' + i);
  await button(page, 'Refresh').click();
  const policies = region(page, 'Workspace policies');
  for (const [list, pageSize] of [
    [policies, 5],
    [history, 6],
  ] as const) {
    await expect(list.getByRole('listitem')).toHaveCount(pageSize);
    await list.getByRole('button', { name: 'Next page' }).click();
    await expect(list.getByRole('listitem')).toHaveCount(1);
    await list.getByRole('button', { name: 'Previous page' }).click();
    await expect(list.getByRole('listitem')).toHaveCount(pageSize);
  }
  await history.getByRole('button', { name: 'View decision' }).first().click();
  const items = region(page, 'Compared findings');
  await expect(items.getByRole('listitem')).toHaveCount(12);
  await expect(result.getByRole('button', { name: 'Close' })).toBeInViewport();
  await items.getByRole('button', { name: 'Next page' }).click();
  await expect(items.getByRole('listitem')).toHaveCount(1);
  await items.getByRole('button', { name: 'Previous page' }).click();
  await expect(items.getByRole('listitem')).toHaveCount(12);
  await fits(page);
});

test('policy and decision failures recover and stale authorizations cannot mutate', async ({
  page,
  desk,
}) => {
  const api = client(page, desk.origin);
  await api.submit(issues(), true);
  for (const method of ['policies', 'history', 'get', 'evaluate', 'retire', 'preview']) {
    await page.route('**/capabilities/releases.' + method, (r) => r.abort(), { times: 1 });
  }
  const rule = await pause(page, 'policies');
  const runs = await pause(page, 'history');
  await page.goto(desk.origin + '/releases');
  try {
    await expect(page.getByText('Loading policies...')).toBeVisible();
    await expect(page.getByText('Loading decisions...')).toBeVisible();
  } finally {
    rule();
    runs();
  }
  // The first intercepted request continues to the actual server.
  await button(page, 'Refresh').click();
  await expect(page.getByText('Could not load policies.', { exact: false })).toBeVisible();
  await expect(page.getByText('Could not load decisions.', { exact: false })).toBeVisible();
  await button(page, 'Refresh').click();
  await expect(page.getByText(/No policies yet/)).toBeVisible();
  await button(page, 'New policy').click();
  await fillPolicy(page);
  await button(page, 'Preview policy').click();
  await expect(dialog(page, 'New release policy')).toContainText('Could not complete');
  await button(page, 'Preview policy').click();
  await api.submit(issues(one('drift')), true);
  await button(page, 'Activate version 1').click();
  await expect(dialog(page, 'New release policy')).toContainText('baseline changed');
  await button(page, 'Preview policy').click();
  await button(page, 'Activate version 1').click();
  await button(page, 'Check commit').click();
  await field(page, 'Candidate commit SHA').fill(candidate);
  await button(page, 'Run check').click();
  await expect(dialog(page, 'Check a commit')).toContainText('Could not confirm');
  await button(page, 'Run check').click();
  const result = dialog(page, 'Release decision');
  await expect(result).toContainText('Could not read');
  await button(page, 'Try again').click();
  await expect(result).toContainText('Incomplete');
  await button(page, 'Close').click();
  await button(page, 'Retire').click();
  await button(page, 'Confirm retirement').click();
  await expect(dialog(page, 'Retire policy')).toContainText('Could not complete');
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await button(page, 'Confirm retirement').click();
  await expect(dialog(page, 'Retire policy')).toContainText('active signed-in administrator');
  await button(page, 'Cancel').click();
  await page.reload();
  await expect(button(page, 'Check commit')).toBeVisible();
  await expect(button(page, 'Retire')).toHaveCount(0);
  expect(await desk.app`select id from release_policies`).toHaveLength(1);
});

test('select an OpenGrep JSON release stream and pin its exact baseline', async ({
  page,
  desk,
}) => {
  const api = client(page, desk.origin);
  await api.submit({ version: '2.1.0', results: [], errors: [] }, true);
  await page.goto(desk.origin + '/releases');
  await button(page, 'New policy').click();
  await fillPolicy(page);
  await field(page, 'Format 1').selectOption('opengrep');
  await field(page, 'Channel 1').fill('OpenGrep');
  await button(page, 'Preview policy').click();
  await expect(button(page, 'Activate version 1')).toBeVisible();
  await button(page, 'Activate version 1').click();
  await expect(page.getByText(/Policy version 1 is active/)).toBeVisible();
  await page.reload();
  await expect(page.getByText(/OpenGrep JSON/).first()).toBeVisible();
  await fits(page);
});

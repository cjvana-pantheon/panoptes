import { readFile } from 'node:fs/promises';
import { invoke, type Ctx } from '@panoptes/capabilities';
import type { Sql } from '@panoptes/db';
import type { Locator, Page } from '@playwright/test';
import { z } from 'zod';
import { expect, test } from './desk.js';

const scope = { repository: 'demo/shop', workspace: 'apps/store' };
const baseline = 'a'.repeat(40);
const candidate = 'b'.repeat(40);
const button = (root: Page | Locator, name: string) =>
  root.getByRole('button', { name, exact: true });
const dialog = (page: Page, name: string) => page.getByRole('dialog', { name, exact: true });
const region = (page: Page, name: string) => page.getByRole('region', { name, exact: true });
const field = (root: Page | Locator, name: string) => root.getByLabel(name, { exact: true });
const issues = (...rules: string[]) => ({
  format: 'issues-v1',
  tool: 'Forms',
  issues: rules.map((rule) => ({ rule, severity: 'high', path: 'src/Checkout.tsx', line: 14 })),
});

function context(desk: { app: Sql; accountId: string }): Ctx {
  return {
    db: desk.app,
    actor: { kind: 'account', id: desk.accountId, scopes: ['admin'] },
    now: () => new Date(),
  };
}

async function reviewed(ctx: Ctx, method: 'intake' | 'releases', data: object) {
  const preview = await invoke(ctx, method + '.preview', data);
  const { digest } = z.object({ digest: z.string() }).parse(preview);
  await invoke(ctx, method === 'intake' ? 'intake.apply' : 'releases.activate', {
    ...data,
    digest,
  });
}

async function upload(ctx: Ctx, report: object, changes: Record<string, string> = {}) {
  await reviewed(ctx, 'intake', {
    ...scope,
    branch: 'main',
    commit_sha: baseline,
    ...changes,
    report: JSON.stringify(report),
  });
}

async function releaseFixture(ctx: Ctx) {
  await upload(ctx, issues());
  await reviewed(ctx, 'releases', {
    ...scope,
    branch: 'release',
    baseline_sha: baseline,
    baseline_branch: 'main',
    threshold: 'high',
    previous_id: null,
    streams: [{ format: 'issues', channel: 'Forms' }],
  });
  await upload(ctx, issues('new-label'), { branch: 'release', commit_sha: candidate });
}

async function dismiss(page: Page, target: Locator, opener: Locator) {
  await expect(target).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(target).toHaveCount(0);
  await expect(opener).toBeFocused();
}

// Pause just the named local write. A pending save must not dismiss on Escape.
async function submitWhileBusy(page: Page, target: Locator, method: string, name: string) {
  const gate = Promise.withResolvers<void>();
  await page.route(
    '**/capabilities/' + method,
    async (route) => {
      await gate.promise;
      await route.continue();
    },
    { times: 1 }
  );
  try {
    await button(target, name).click();
    await expect(button(target, 'Cancel')).toBeDisabled();
    await page.keyboard.press('Escape');
    await expect(target).toBeVisible();
    await expect(button(target, 'Cancel')).toBeDisabled();
  } finally {
    gate.resolve();
  }
}

test('each downloaded report can be previewed through the picker without saving', async ({
  page,
  desk,
}) => {
  await page.goto(desk.origin + '/intake');
  await field(page, 'Repository').fill('orchard/storefront');
  await field(page, 'Workspace folder').fill('apps/checkout');
  await field(page, 'Full commit SHA').fill(baseline);
  for (const [format, expected] of [
    ['Issues v1', '2 issues'],
    ['SARIF', '1 issue'],
    ['OpenGrep JSON', '1 issue'],
    ['CycloneDX', '2 components'],
  ] as const) {
    await button(page, 'Try an example').click();
    const examples = dialog(page, 'Example reports');
    await button(examples, format).click();
    await expect(examples.getByRole('status')).toContainText(expected);
    const pending = page.waitForEvent('download');
    await button(examples, 'Download example').click();
    const file = await pending;
    await button(examples, 'Back to import').click();
    await field(page, 'Report file').setInputFiles({
      name: file.suggestedFilename(),
      mimeType: 'application/json',
      buffer: await readFile(await file.path()),
    });
    await button(page, 'Preview report').click();
    const preview = region(page, 'Preview');
    await expect(preview.getByRole('status')).toContainText(expected);
    await expect(preview.getByRole('heading')).toContainText(format);
    await expect(preview).toContainText('orchard/storefront');
    await expect(button(preview, 'Import report')).toBeEnabled();
    await button(page, 'Remove selected file').click();
    await expect(preview).toHaveCount(0);
  }
  expect(await desk.app`select id from intake_reports`).toHaveLength(0);
  expect(await desk.app`select id from findings`).toHaveLength(0);
});

test('empty reports preserve prior findings and comparison links return to their records', async ({
  page,
  desk,
}) => {
  const ctx = context(desk);
  await upload(ctx, issues('field-label'));
  await upload(ctx, issues('field-label'), { commit_sha: candidate });
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.goto(desk.origin + '/intake');
  const receipt = dialog(page, 'Report receipt');
  const history = region(page, 'Import history');
  await button(history, 'View receipt').first().click();
  await button(receipt, 'Compare with previous').click();
  await expect(receipt).toContainText('No changes in the submitted records.');
  await expect(receipt).toContainText('1 unchanged');
  await button(receipt, 'Close').click();

  await field(page, 'Repository').fill(scope.repository);
  await field(page, 'Workspace folder').fill(scope.workspace);
  await field(page, 'Full commit SHA').fill('c'.repeat(40));
  await field(page, 'Report file').setInputFiles({
    name: 'empty.json',
    mimeType: 'application/json',
    buffer: Buffer.from(JSON.stringify(issues())),
  });
  await button(page, 'Preview report').click();
  const preview = region(page, 'Preview');
  await expect(preview.getByRole('status')).toContainText('0 issues');
  await expect(preview).toContainText('Only a receipt will be saved.');
  await expect(preview).toContainText('Existing findings stay unchanged.');
  await button(preview, 'Import report').click();
  await button(page, 'View saved receipt').click();
  await expect(receipt).toContainText('No entries were saved. Existing findings are unchanged.');
  await page.reload();
  await expect(history.getByRole('listitem')).toHaveCount(3);
  await button(history, 'View receipt').first().click();
  await button(receipt, 'Compare with previous').click();
  const changes = region(page, 'Report changes');
  await expect(changes).toContainText('1 omitted');
  await expect(changes).toContainText('They remain in the system.');
  const finding = changes.getByRole('link', { name: 'Forms / field-label' });
  const rows = await desk.app<{ id: string; status: string }[]>`select id, status from findings`;
  expect(rows).toMatchObject([{ status: 'open' }]);
  await expect(finding).toHaveAttribute('href', '/findings/' + rows[0]?.id);
  await finding.press('Enter');
  await expect(page.getByRole('heading', { name: 'Forms / field-label' })).toBeVisible();
  await expect(receipt).toHaveCount(0);
  await page.goBack();
  await expect(history.getByRole('listitem')).toHaveCount(3);
});

test('retirement preserves decisions and an administrator can reactivate a later revision', async ({
  page,
  desk,
}) => {
  await releaseFixture(context(desk));
  await page.goto(desk.origin + '/releases');
  const policies = region(page, 'Workspace policies');
  const history = region(page, 'Decision history');
  const check = dialog(page, 'Check a commit');
  const decision = dialog(page, 'Release decision');
  const retirement = dialog(page, 'Retire policy');
  const editor = dialog(page, 'Revise policy');

  await button(page, 'New policy').click();
  await field(page, 'Repository').fill('demo/shop');
  await dismiss(page, dialog(page, 'New release policy'), button(page, 'New policy'));
  await button(policies, 'Check commit').click();
  await field(check, 'Candidate commit SHA').fill(candidate);
  await dismiss(page, check, button(policies, 'Check commit'));
  await expect(history).toContainText('No decisions yet');
  await button(policies, 'Check commit').click();
  await expect(field(check, 'Candidate commit SHA')).toHaveValue('');
  await field(check, 'Candidate commit SHA').fill(candidate);
  await submitWhileBusy(page, check, 'releases.evaluate', 'Run check');
  await expect(decision).toContainText('Blocking / New finding');
  await button(decision, 'Close').click();

  await button(policies, 'Retire').click();
  await dismiss(page, retirement, button(policies, 'Retire'));
  await expect(policies).toContainText('Version 1');
  await button(policies, 'Retire').click();
  await submitWhileBusy(page, retirement, 'releases.retire', 'Confirm retirement');
  await expect(policies).toContainText('Retired');
  await expect(policies).toContainText('Version 2');
  await expect(button(policies, 'Check commit')).toHaveCount(0);
  await button(history, 'View decision').click();
  await expect(decision).toContainText('Stale / Policy changed');
  await expect(decision).toContainText('Version 1');
  await expect(decision).toContainText('Blocking / New finding');
  await button(decision, 'Close').click();

  await button(policies, 'Revise').click();
  await field(editor, 'Block new findings at or above').selectOption('critical');
  await button(editor, 'Preview policy').click();
  await expect(button(editor, 'Activate version 3')).toBeVisible();
  await dismiss(page, editor, button(policies, 'Revise'));
  await button(policies, 'Revise').click();
  const threshold = field(editor, 'Block new findings at or above');
  await expect(threshold).toHaveValue('high');
  await threshold.selectOption('critical');
  await button(editor, 'Preview policy').click();
  await submitWhileBusy(page, editor, 'releases.activate', 'Activate version 3');
  await expect(policies).toContainText('Version 3');
  await page.reload();
  await expect(policies).toContainText('critical and above');
  await button(policies, 'Check commit').click();
  await field(check, 'Candidate commit SHA').fill(candidate);
  await button(check, 'Run check').click();
  await expect(decision).toContainText('Pass');
  await expect(decision).toContainText('Below threshold');
  await button(decision, 'Close').click();
  await expect(history.getByRole('listitem')).toHaveCount(2);
  await expect(history.getByRole('listitem').last()).toContainText('Blocked');
  await expect(history.getByRole('listitem').last()).toContainText('Stale / Policy changed');
});

test('stale dispositions and report replacements leave the saved comparison intact', async ({
  page,
  desk,
}) => {
  const ctx = context(desk);
  await releaseFixture(ctx);
  await invoke(ctx, 'releases.evaluate', {
    ...scope,
    branch: 'release',
    version: 1,
    commit_sha: candidate,
  });
  await page.goto(desk.origin + '/releases');
  const history = region(page, 'Decision history');
  const decision = dialog(page, 'Release decision');
  await expect(history).toContainText('1 blocking / 1 new');
  const [issue] = await desk.app`select id from findings`;
  await invoke(ctx, 'findings.triage', {
    id: z.guid().parse(issue?.id),
    status: 'fixed',
    reason: 'Reviewed in this release',
  });
  await button(page, 'Refresh').click();
  await expect(history).toContainText('Stale / Disposition changed');
  await button(history, 'View decision').click();
  await expect(decision).toContainText('This is a historical result.');
  await expect(decision).toContainText('Stale / Disposition changed');
  await expect(decision).toContainText('Blocking / New finding');
  await button(decision, 'Close').click();

  await button(page, 'Check commit').click();
  await field(page, 'Candidate commit SHA').fill(candidate);
  await button(page, 'Run check').click();
  await expect(decision).toContainText('Pass');
  await expect(decision).toContainText('Fixed');
  await button(decision, 'Close').click();
  await upload(ctx, issues(), { branch: 'release', commit_sha: candidate });
  await button(page, 'Refresh').click();
  const latest = history.getByRole('listitem').first();
  await expect(latest).toContainText('Stale / Reports changed');
  await button(latest, 'View decision').click();
  await expect(decision).toContainText('Stale / Reports changed');
  await expect(decision).toContainText('Fixed');
  await button(decision, 'Candidate receipt').click();
  const receipt = dialog(page, 'Report receipt');
  await expect(receipt.getByRole('link', { name: 'Forms / new-label' })).toBeVisible();
  await dismiss(page, receipt, button(decision, 'Candidate receipt'));
  await button(decision, 'Close').click();
  await page.reload();
  await expect(history.getByRole('listitem')).toHaveCount(2);
  await expect(history.getByRole('listitem').last()).toContainText('1 blocking / 1 new');
});

test('competing edits invalidate the old policy preview and a pending commit check', async ({
  page,
  desk,
}) => {
  await releaseFixture(context(desk));
  await page.goto(desk.origin + '/releases');
  const policies = region(page, 'Workspace policies');
  const editor = dialog(page, 'Revise policy');
  await button(policies, 'Revise').click();
  await field(editor, 'Block new findings at or above').selectOption('critical');
  await button(editor, 'Preview policy').click();
  await expect(button(editor, 'Activate version 2')).toBeVisible();

  const other = await page.context().newPage();
  try {
    await other.goto(desk.origin + '/releases');
    await button(other, 'Revise').click();
    await field(other, 'Block new findings at or above').selectOption('medium');
    await button(other, 'Preview policy').click();
    await button(other, 'Activate version 2').click();
    await expect(region(other, 'Workspace policies')).toContainText('medium and above');

    await page.bringToFront();
    await button(editor, 'Activate version 2').click();
    await expect(editor.getByRole('alert')).toContainText('The policy or baseline changed.');
    await expect(button(editor, 'Activate version 2')).toHaveCount(0);
    await button(editor, 'Cancel').click();
    await button(page, 'Refresh').click();
    await expect(policies).toContainText('Version 2 / medium and above');
    await button(policies, 'Check commit').click();
    await field(page, 'Candidate commit SHA').fill(candidate);

    await other.bringToFront();
    await button(other, 'Retire').click();
    await button(other, 'Confirm retirement').click();
    await expect(region(other, 'Workspace policies')).toContainText('Retired');
  } finally {
    await other.close();
  }
  const check = dialog(page, 'Check a commit');
  await button(check, 'Run check').click();
  await expect(check.getByRole('alert')).toContainText('The active policy changed.');
  await button(check, 'Cancel').click();
  await button(page, 'Refresh').click();
  await expect(policies).toContainText('Retired');
  await expect(button(policies, 'Check commit')).toHaveCount(0);
  await expect(region(page, 'Decision history')).toContainText('No decisions yet');
  expect(await desk.app`select id from release_policies`).toHaveLength(3);
  expect(await desk.app`select id from release_decisions`).toHaveLength(0);
});

const openUnassigned = async (page: Page) =>
  page.getByRole('button', { name: /^Unassigned workspaces/ }).click();

test('unassigned workspaces recover a failed read and offer an import on first use', async ({
  page,
  desk,
}) => {
  await page.goto(desk.origin + '/services');
  await expect(page.getByRole('heading', { name: 'No services yet' })).toBeVisible();
  await page.route('**/capabilities/services.workspaces', (route) => route.abort(), { times: 1 });
  await openUnassigned(page);
  const list = region(page, 'Unassigned workspaces');
  await expect(list.getByRole('alert')).toBeVisible();
  await button(list, 'Retry').press('Enter');
  await expect(list).toContainText('No unassigned workspaces.');
  await list.getByRole('link', { name: 'Import a CI report' }).press('Enter');
  await expect(page.getByRole('heading', { name: 'CI reports' })).toBeVisible();
  await page.goBack();
  await upload(context(desk), issues());
  await openUnassigned(page);
  await expect(list).toContainText(scope.workspace);
  await expect(list.getByRole('link', { name: 'Import a CI report' })).toHaveCount(0);
});

test('assignment pickers retry and retain a later service choice on the previous page', async ({
  page,
  desk,
}) => {
  await upload(context(desk), issues('field-label'));
  await desk.owner`insert into services(name,owner_account_id,criticality,sensitivity,changed_by)
    select 'Service '||n,${desk.accountId},'low','internal',${desk.accountId} from generate_series(1,21)n`;
  await page.goto(desk.origin + '/services');
  const catalog = page.getByRole('list', { name: 'Services' });
  const openAdd = button(catalog, 'Add workspace').first();
  const add = dialog(page, 'Add workspace');
  await expect(openAdd).toBeEnabled();
  await page.route('**/capabilities/services.workspaces', (route) => route.abort(), { times: 1 });
  await openAdd.click();
  await expect(add.getByRole('alert')).toBeVisible();
  await button(add, 'Retry').click();
  await field(add, 'Workspace').selectOption({ label: 'demo/shop / apps/store' });
  await expect(button(add, 'Add workspace')).toBeEnabled();
  await dismiss(page, add, openAdd);

  await openUnassigned(page);
  const openAssign = button(region(page, 'Unassigned workspaces'), 'Assign workspace');
  const assign = dialog(page, 'Assign workspace');
  await expect(openAssign).toBeEnabled();
  await page.route('**/capabilities/services.list', (route) => route.abort(), { times: 1 });
  await openAssign.click();
  await expect(assign.getByRole('alert')).toBeVisible();
  await button(assign, 'Retry').click();
  await expect(field(assign, 'Service').getByRole('option')).toHaveCount(21);
  await dismiss(page, assign, openAssign);
  await openAssign.click();
  await button(assign, 'Next page').click();
  const choice = field(assign, 'Service');
  await expect(choice.getByRole('option')).toHaveCount(2);
  const [id] = await choice.selectOption({ index: 1 });
  const label = await choice.getByRole('option').last().innerText();
  await button(assign, 'Previous page').click();
  await expect(choice.getByRole('option')).toHaveCount(22);
  await expect(choice).toHaveValue(z.guid().parse(id));
  await expect(choice.getByRole('option', { name: label })).toHaveCount(1);
  await submitWhileBusy(page, assign, 'services.membership', 'Assign workspace');
  await expect(region(page, 'Linked workspaces')).toContainText(scope.workspace);
  await expect(catalog.getByRole('heading', { level: 2 })).toHaveText(label.split(' / ')[0] ?? '');
  await expect(page.getByRole('button', { name: 'Unassigned workspaces (0)' })).toBeVisible();
  const current =
    await desk.app`select service_id from service_workspaces where removed_at is null`;
  expect(current).toMatchObject([{ service_id: id }]);
});

test('a concurrent assignment wins once and Escape protects removal and archive dialogs', async ({
  page,
  desk,
}) => {
  const ctx = context(desk);
  await upload(ctx, issues('field-label'));
  for (const name of ['Storefront', 'Reporting']) {
    await invoke(ctx, 'services.register', {
      name,
      owner_account_id: desk.accountId,
      criticality: 'high',
      sensitivity: 'internal',
    });
  }

  async function pick(tab: Page, service: string) {
    await tab.goto(desk.origin + '/services');
    await openUnassigned(tab);
    await button(tab, 'Assign workspace').click();
    const assign = dialog(tab, 'Assign workspace');
    await field(assign, 'Service').selectOption({ label: service + ' / Operator' });
    return assign;
  }
  const first = await pick(page, 'Reporting');
  const other = await page.context().newPage();
  try {
    const second = await pick(other, 'Storefront');
    await button(second, 'Assign workspace').click();
    await expect(region(other, 'Linked workspaces')).toContainText(scope.workspace);
  } finally {
    await other.close();
  }
  await button(first, 'Assign workspace').click();
  await expect(first.getByRole('alert')).toContainText('The service or assignment changed.');
  await button(first, 'Cancel').click();
  await button(page, 'Refresh').click();
  await expect(region(page, 'Unassigned workspaces')).toContainText('No unassigned workspaces.');
  await button(page, 'Service catalog').click();
  const service = page
    .getByRole('listitem')
    .filter({ has: page.getByRole('heading', { name: 'Storefront' }) });
  await button(service, 'View workspaces').click();
  const linked = region(page, 'Linked workspaces');
  await expect(linked).toContainText(scope.workspace);
  const remove = button(linked, 'Remove workspace');
  const archive = button(service, 'Archive');
  await remove.click();
  await dismiss(page, dialog(page, 'Remove workspace'), remove);
  await archive.click();
  await dismiss(page, dialog(page, 'Archive service'), archive);
  await expect(linked).toContainText(scope.workspace);
  const current =
    await desk.app`select s.name from service_workspaces w join services s on s.id=w.service_id where w.removed_at is null`;
  expect(current).toMatchObject([{ name: 'Storefront' }]);

  await remove.click();
  await submitWhileBusy(
    page,
    dialog(page, 'Remove workspace'),
    'services.membership',
    'Remove workspace'
  );
  await expect(service).toContainText('No workspaces');
  await button(service, 'Add workspace').click();
  const add = dialog(page, 'Add workspace');
  await field(add, 'Workspace').selectOption({ label: 'demo/shop / apps/store' });
  await submitWhileBusy(page, add, 'services.membership', 'Add workspace');
  await expect(linked).toContainText(scope.workspace);
  await archive.click();
  await submitWhileBusy(
    page,
    dialog(page, 'Archive service'),
    'services.archive',
    'Archive service'
  );
  await expect(service).toContainText('Archived');
  await page.reload();
  await openUnassigned(page);
  await expect(region(page, 'Unassigned workspaces')).toContainText(scope.workspace);
  expect(await desk.app`select id from findings`).toHaveLength(1);
});

test('an exact component map follows workspace filters, paging and receipt scope', async ({
  page,
  desk,
}) => {
  const ctx = context(desk);
  const component = { type: 'library', name: 'shared-ui', version: '2.3.4' };
  for (let index = 1; index <= 11; index++) {
    await upload(
      ctx,
      { bomFormat: 'CycloneDX', specVersion: '1.6', components: [component] },
      { workspace: 'packages/panel-' + index }
    );
  }
  await page.goto(desk.origin + '/workspaces');
  await button(page, 'Component index').click();
  await page.getByRole('button', { name: /View workspace map/ }).press('Enter');
  const map = region(page, 'Component map');
  const rows = map.getByRole('listitem');
  const headings = page.getByRole('main').getByRole('heading', { level: 2 });
  await expect(map).toBeFocused();
  await expect(rows).toHaveCount(10);
  await expect(map).toContainText('10 workspaces');
  const first = await headings.allTextContents();
  expect(first).toHaveLength(10);
  await button(page, 'Next page').click();
  await expect(rows).toHaveCount(1);
  await expect(map).toContainText('1 workspace');
  await expect(headings).toHaveCount(1);
  const remaining = await headings.innerText();
  expect(first).not.toContain(remaining);
  await expect(map).toContainText(remaining);
  const receipt = map.getByRole('button', { name: /Latest inventory/ });
  await receipt.click();
  const details = dialog(page, 'Report receipt');
  await expect(details).toContainText(remaining);
  await expect(details).toContainText('shared-ui@2.3.4');
  await dismiss(page, details, receipt);
  await button(page, 'Previous page').click();
  await expect(headings).toHaveText(first);
  await expect(rows).toHaveCount(10);
  await field(page, 'Repository or path').fill('packages/panel-11');
  await button(page, 'Search').click();
  await expect(rows).toHaveCount(1);
  await expect(map).toContainText('packages/panel-11');
  await expect(button(page, 'Next page')).toHaveCount(0);
  await page.reload();
  await expect(map).toContainText('packages/panel-11');
  await expect(field(page, 'Exact component')).toHaveValue('library / shared-ui@2.3.4');
  await button(page, 'Clear').click();
  await expect(map).toHaveCount(0);
  await expect(headings).toHaveCount(10);
});

test('move from package to the right record and back across pages with identical folder names', async ({
  page,
  desk,
}) => {
  const ctx = context(desk);
  const inventory = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    components: [{ type: 'library', name: 'shared-ui', version: '3.1.8' }],
  };
  for (let i = 0; i < 11; i++) await upload(ctx, inventory, { repository: 'demo/project-' + i });
  await upload(ctx, inventory, { workspace: '.' });
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.route('**/assets/assembly-small-*.webp', (route) => route.abort());
  await page.goto(desk.origin + '/workspaces');
  const back = page.getByRole('button', { name: /Back to map/ });
  await expect(back).toHaveCount(0);
  await button(page, 'Component index').click();
  await page.getByRole('button', { name: /View workspace map/ }).press('Enter');
  const map = region(page, 'Component map');
  await expect(map).toBeFocused();
  const filters = page.locator('.workspace-filters');
  const mast = page.getByRole('banner');
  const belowMast = async () => {
    const header = await mast.boundingBox();
    const actions = await button(filters, 'Clear').boundingBox();
    if (!header || !actions) throw new Error('Expected the toolbar and Clear action.');
    expect(actions.y).toBeGreaterThanOrEqual(header.y + header.height);
  };
  await belowMast();
  await expect(map.locator('img')).toBeHidden();
  await expect(map.locator('.map-fallback')).toBeVisible();
  const jumps = map.getByRole('button', { name: /View workspace details in/ });
  async function roundTrip(index: number, keyboard: boolean) {
    const jump = jumps.nth(index);
    const target = page.getByRole('main').getByRole('heading', { level: 2 }).nth(index);
    const opener = back.nth(index);
    const record = await jump.getAttribute('aria-controls');
    const focus = await jump.getAttribute('id');
    expect(record).toBeTruthy();
    expect(focus).toBeTruthy();
    expect(record).not.toContain('demo');
    await expect(target).toHaveAttribute('id', record ?? '');
    await expect(opener).toHaveAttribute('aria-controls', focus ?? '');
    const workspace = (await jump.locator('span:not(.sr-only)').innerText()).trim();
    const repo = await jump.locator('..').locator('small').first().innerText();
    if (keyboard) await jump.press('Enter');
    else await jump.click();
    await expect(target).toHaveText(workspace);
    await expect(target).toHaveAccessibleDescription(repo);
    await expect(target).toBeFocused();
    await expect(target).toBeInViewport();
    await expect(page).toHaveURL(desk.origin + '/workspaces');
    if (keyboard) await opener.press('Space');
    else await opener.click();
    await expect(jump).toBeFocused();
    await expect(jump).toBeInViewport();
    await expect(page).toHaveURL(desk.origin + '/workspaces');
  }
  await expect(jumps).toHaveCount(10);
  await expect(map).toContainText('10 without an active owner');
  await roundTrip(8, true);
  await roundTrip(0, false);
  await button(page, 'Next page').click();
  await expect(jumps).toHaveCount(2);
  await expect(map).toContainText('2 without an active owner');
  await roundTrip(1, true);
  await page.reload();
  await expect(jumps).toHaveCount(10);
  await page.emulateMedia({ forcedColors: 'active', reducedMotion: 'reduce' });
  await field(page, 'Repository or path').fill('demo/shop');
  await button(page, 'Search').click();
  await expect(jumps).toHaveCount(1);
  await expect(jumps).toContainText('Repository root');
  await roundTrip(0, false);
  await button(page, 'Clear').press('Enter');
  await expect(map).toHaveCount(0);
  await expect(back).toHaveCount(0);
  await expect(field(page, 'Repository or path')).toBeFocused();
  await expect(field(page, 'Repository or path')).toBeInViewport();
});

import type { Locator, Page } from '@playwright/test';
import { serviceReference } from '@panoptes/core/services';
import { z } from 'zod';
import { expect, test } from './desk.js';
import { openArea } from './screens.js';

const route = '/api/v1/capabilities/';
const pair = { repository: 'demo/store', workspace: 'apps/site' };
const other = { repository: 'demo/store', workspace: 'apps/site-docs' };
const overview = { name: 'Storefront', criticality: 'high', sensitivity: 'internal' } as const;
const width = () => document.documentElement.scrollWidth <= window.innerWidth + 1;
const action = (root: Page | Locator, name: string) =>
  root.getByRole('button', { name, exact: true });
const select = async (input: Locator, matching: RegExp) => {
  const choice = input.getByRole('option', { name: matching });
  await expect(choice).toHaveCount(1);
  const value = await choice.getAttribute('value');
  if (!value) throw Error('Expected an active selection');
  await input.selectOption(value);
};
function catalog(page: Page, origin: string) {
  const post = (method: string, data: object) =>
    page.request.post(origin + route + method, { data, headers: { origin } });
  const api = async (method: string, data: object) => {
    const response = await post(method, data);
    expect(response.status()).toBe(200);
    return z.object({ result: z.unknown() }).parse(await response.json()).result;
  };
  const importReport = async (scope = pair, issues = true) => {
    const report = issues
      ? {
          format: 'issues-v1',
          tool: 'Quality',
          issues: [{ rule: 'label', path: 'src/forms.ts', line: 1, severity: 'high' }],
        }
      : { bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, components: [] };
    const input = {
      ...scope,
      branch: 'main',
      commit_sha: 'a'.repeat(40),
      report: JSON.stringify(report),
    };
    const digest = z
      .object({ digest: z.string() })
      .parse(await api('intake.preview', input)).digest;
    return api('intake.apply', { ...input, digest });
  };
  const main = page.getByRole('main');
  const dialog = page.getByRole('dialog');
  const button = (name: string) => action(page, name);
  const submit = (name: string) => action(dialog, name);
  const owner = dialog.getByLabel('Service owner', { exact: true });
  const name = dialog.getByLabel('Service name');
  const criticality = dialog.getByLabel('Business criticality');
  const sensitivity = dialog.getByLabel('Data sensitivity');
  const search = main.getByLabel('Service, owner, repository or workspace');
  const show = main.getByLabel('Show', { exact: true });
  const unassigned = () => main.getByRole('button', { name: /^Unassigned workspaces/ }).click();
  const open = () => page.goto(origin + '/services');
  const row = (name: string) =>
    main
      .getByRole('listitem')
      .filter({ has: page.getByRole('heading', { name, level: 2, exact: true }) });
  const linked = main.getByRole('region', { name: 'Linked workspaces' });
  return {
    post,
    api,
    importReport,
    open,
    button,
    submit,
    main,
    dialog,
    owner,
    name,
    criticality,
    sensitivity,
    search,
    show,
    unassigned,
    row,
    linked,
  };
}

test('first use, loading, retry, keyboard, owner directory, save in progress and duplicate recovery', async ({
  page,
  desk,
}) => {
  const { button, submit, main, dialog, owner, name, criticality, sensitivity, unassigned, row } =
    catalog(page, desk.origin);
  await desk.owner`insert into accounts(display_name,email,role)
 select 'Shift '||n,'staff-'||n||'@example.test','member' from generate_series(1,23)n`;
  await page.goto(desk.origin + '/');
  const load = Promise.withResolvers<void>();
  await page.route(
    '**' + route + 'services.list',
    async (route) => {
      await load.promise;
      await route.abort();
    },
    { times: 1 }
  );
  await openArea(page, 'Inventory');
  try {
    await expect(main.getByText('Loading services...')).toBeVisible();
  } finally {
    load.resolve();
  }
  await expect(main.getByRole('alert')).toBeVisible();
  await button('Retry').click();
  await expect(main.getByRole('heading', { name: 'No services yet' })).toBeVisible();
  await unassigned();
  await expect(main.getByText(/No unassigned workspaces/)).toBeVisible();
  await button('Service catalog').click();
  await main.getByRole('link', { name: 'Import a CI report' }).click();
  await expect(page.getByRole('heading', { name: 'Import history' })).toBeVisible();
  await page.goBack();
  const register = button('Register service');
  await register.focus();
  await page.keyboard.press('Enter');
  await expect(dialog).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(dialog).toHaveCount(0);
  await expect(register).toBeFocused();
  await register.click();
  await name.fill(' '.repeat(4));
  await expect(submit('Register service')).toBeDisabled();
  await expect(owner.getByRole('option')).toHaveCount(21);
  await submit('Next page').click();
  await expect(owner.getByRole('option')).toHaveCount(5);
  await submit('Previous page').click();
  await expect(owner.getByRole('option')).toHaveCount(21);
  const filter = dialog.getByLabel('Filter service owners');
  await filter.fill('Nobody');
  await expect(dialog.getByText('No matches. Try a shorter filter.')).toBeVisible();
  await filter.fill('Operator');
  await select(owner, /^Operator /);
  await expect(submit('Register service')).toBeDisabled();
  await name.fill('x'.repeat(100));
  await expect(name).toHaveValue('x'.repeat(80));
  await name.fill('  Storefront    site  ');
  await criticality.selectOption('critical');
  await sensitivity.selectOption('restricted');
  expect(await dialog.evaluate((e) => e.scrollWidth <= e.clientWidth + 1)).toBe(true);
  const save = Promise.withResolvers<void>();
  await page.route(
    '**' + route + 'services.register',
    async (route) => {
      await save.promise;
      await route.continue();
    },
    { times: 1 }
  );
  await submit('Register service').click();
  try {
    await expect(submit('Saving...')).toBeDisabled();
    await expect(submit('Cancel')).toBeDisabled();
    await page.keyboard.press('Escape');
    await expect(dialog).toBeVisible();
  } finally {
    save.resolve();
  }
  const service = row('Storefront site');
  await expect(main.getByText('Service registered.')).toBeFocused();
  await expect(service).toContainText('Criticality');
  await expect(service).toContainText('Critical');
  await expect(service).toContainText('Restricted');
  await expect(service).toContainText('No workspaces');
  await register.click();
  await name.fill('STOREFRONT SITE');
  await select(owner, /^Operator /);
  await submit('Register service').click();
  await expect(dialog.getByRole('alert')).toContainText('unique service name');
  await name.fill('Reporting');
  await submit('Register service').click();
  await expect(row('Reporting')).toContainText('Unassessed');
  await page.reload();
  await expect(service).toContainText('Operator');
  await expect(row('Reporting')).toBeVisible();
  expect(await page.evaluate(width)).toBe(true);
});

test('assign imported scope on registration, inspect overdue work and open only the exact receipts', async ({
  page,
  desk,
}) => {
  const {
    button,
    submit,
    main,
    dialog,
    owner,
    name,
    criticality,
    sensitivity,
    search,
    show,
    unassigned,
    row,
    linked,
    importReport,
    open,
  } = catalog(page, desk.origin);
  await importReport();
  await importReport(other, false);
  await desk.owner`update findings set first_seen_at=now()-interval '50 days'`;
  await open();
  await unassigned();
  const query = main.getByLabel('Filter by repository or workspace');
  await query.fill('other/folder');
  await expect(main.getByText('No workspaces match this filter.')).toBeVisible();
  await query.fill('site-docs');
  await expect(main.getByText('No issue report', { exact: true })).toBeVisible();
  await query.fill('');
  const work = main
    .getByRole('listitem')
    .filter({ has: page.getByRole('heading', { name: pair.workspace, exact: true }) });
  await action(work, 'Assign workspace').click();
  await expect(dialog).toContainText('No services with active owners');
  await submit('Register a new service').click();
  await expect(dialog).toContainText('demo/store / apps/site');
  await name.fill(overview.name);
  await select(owner, /^Operator /);
  await criticality.selectOption(overview.criticality);
  await sensitivity.selectOption(overview.sensitivity);
  await submit('Register service').click();
  const service = row(overview.name);
  await expect(service).toContainText('1 workspace');
  await expect(linked).toContainText('Recent issue report');
  await expect(linked).toContainText('Issues v1');
  await expect(linked.locator('dd')).toHaveText(['1', '1', '1', '1']);
  await expect(linked).not.toContainText(other.workspace);
  expect(await page.evaluate(width)).toBe(true);
  await button('Hide workspaces').click();
  await expect(linked).toHaveCount(0);
  await button('Latest receipt').click();
  await expect(dialog).toContainText('Report receipt');
  await expect(dialog).toContainText('src/forms.ts');
  await submit('Close').click();
  await button('Clear filters').click();
  await search.fill('Unknown');
  await expect(main.getByText('No services match these filters.')).toBeVisible();
  for (const q of ['operator', 'demo/store', pair.workspace, overview.name]) {
    await search.fill(q);
    await expect(service).toBeVisible();
  }
  await button('Clear filters').click();
  for (const filter of ['attention', 'urgent', 'overdue']) {
    await show.selectOption(filter);
    await expect(service).toBeVisible();
  }
  await button('View workspaces').click();
  await linked.getByLabel('Filter by repository or workspace').fill('apps/site');
  await action(linked, 'Latest receipt').click();
  await expect(dialog).toContainText('src/forms.ts');
  await submit('Close').click();
  for (const openOnly of [false, true]) {
    await action(linked, openOnly ? 'View past due' : 'View findings').click();
    await expect(page.getByLabel('Repository', { exact: true })).toHaveValue(pair.repository);
    await expect(main.getByLabel('Workspace', { exact: true })).toHaveValue(pair.workspace);
    await expect(page.getByLabel('Overdue only')).toBeChecked({ checked: openOnly });
    await page.goBack();
    await button('View workspaces').click();
  }
  await action(linked, 'CI history').click();
  await expect(page.getByRole('main')).toContainText('demo/store / apps/site');
  await expect(button('All workspaces')).toBeVisible();
  const receipts = page.getByRole('region', { name: 'Import history' });
  await expect(receipts.getByRole('listitem')).toHaveCount(1);
  await expect(receipts.getByRole('listitem')).toContainText(pair.workspace);
  await expect(page.getByRole('main')).not.toContainText(other.workspace);
});

test('assignment, removal, explicit transfer, archive, restore and retained history', async ({
  page,
  desk,
}) => {
  const { api, importReport, open, dialog, button, submit, unassigned, linked, show, row, main } =
    catalog(page, desk.origin);
  const service = row(overview.name);
  await api('services.register', { ...overview, owner_account_id: desk.accountId });
  await importReport();
  await importReport(other, false);
  await open();
  await button('Add workspace').click();
  const scope = dialog.getByLabel('Workspace', { exact: true });
  await expect(submit('Add workspace')).toBeDisabled();
  await dialog.getByLabel('Filter workspaces').fill('apps/site-docs');
  await select(scope, /apps\/site-docs$/);
  await submit('Add workspace').click();
  await expect(linked).toContainText('No issue report');
  await expect(service).toContainText('1 evidence gap');
  await action(linked, 'Remove workspace').click();
  await expect(dialog).toContainText('demo/store / apps/site-docs');
  await submit('Cancel').click();
  await expect(service).toContainText('1 workspace');
  await action(linked, 'Remove workspace').click();
  await submit('Remove workspace').click();
  await expect(service).toContainText('No workspaces');
  await unassigned();
  const target = main
    .getByRole('listitem')
    .filter({ has: page.getByRole('heading', { name: pair.workspace, exact: true }) });
  await action(target, 'Assign workspace').click();
  await expect(submit('Assign workspace')).toBeDisabled();
  await dialog.getByLabel('Filter services').fill('Store');
  await select(dialog.getByLabel('Service', { exact: true }), /^Storefront /);
  await submit('Assign workspace').click();
  await expect(linked).toContainText('Recent issue report');
  await button('Add workspace').click();
  await select(scope, /apps\/site-docs$/);
  await submit('Add workspace').click();
  await expect(service).toContainText('2 workspaces');
  await expect(linked.getByRole('listitem')).toHaveCount(2);
  await button('Add workspace').click();
  await expect(dialog).toContainText('No unassigned workspaces');
  await submit('Cancel').click();
  await button('Archive').click();
  await expect(dialog).toContainText('releases every workspace');
  await submit('Cancel').click();
  await button('Archive').click();
  await submit('Archive service').click();
  await expect(service).toContainText('Archived');
  await expect(button('Restore service')).toBeVisible();
  await show.selectOption('active');
  await expect(main).toContainText('No services match these filters');
  await unassigned();
  await expect(main.getByRole('listitem')).toHaveCount(2);
  await button('Service catalog').click();
  await show.selectOption('archived');
  await button('Restore service').click();
  await expect(dialog).toContainText('Previously released workspaces');
  await submit('Restore service').click();
  await expect(service).toContainText('No workspaces');
  await expect(main.getByRole('button', { name: 'Unassigned workspaces (2)' })).toBeVisible();
  const history =
    await desk.owner`select removed_by from service_workspaces where removed_at is not null`;
  expect(history).toHaveLength(3);
  expect(await desk.owner`select id from intake_reports`).toHaveLength(2);
  expect(await desk.owner`select id from findings`).toHaveLength(1);
});

test('inactive owners, stale revisions, edits and live changes to administrator access', async ({
  page,
  desk,
}) => {
  const {
    api,
    post,
    importReport,
    open,
    dialog,
    button,
    submit,
    name,
    owner,
    criticality,
    sensitivity,
    unassigned,
    row,
    linked,
  } = catalog(page, desk.origin);
  const operator = desk.accountId;
  const account = await api('accounts.create', {
    display_name: 'Release lead',
    email: 'lead@example.test',
    role: 'member',
  });
  const member = z.object({ id: z.guid() }).parse(account);
  const initial = { ...overview, owner_account_id: member.id };
  await importReport();
  const service = serviceReference.parse(
    await api('services.register', { ...initial, initial_workspace: pair })
  );
  await importReport(other, false);
  await open();
  await expect(row(overview.name)).toContainText('Release lead');
  await button('Edit service').click();
  await name.fill('Abandoned');
  await submit('Cancel').click();
  await expect(row(overview.name)).toBeVisible();
  await button('Edit service').click();
  await name.fill('Older edit');
  await api('services.edit', { ...service, ...initial, name: 'Updated title' });
  await submit('Save changes').click();
  await expect(dialog.getByRole('alert')).toContainText('Cancel, refresh');
  await submit('Cancel').click();
  await desk.owner`update accounts set disabled_at=now() where id=${member.id}`;
  await button('Refresh').click();
  await expect(row('Updated title')).toContainText('Inactive owner');
  await expect(button('Add workspace')).toHaveCount(0);
  await button('Edit service').click();
  await expect(dialog).toContainText('Choose a new owner');
  await expect(submit('Save changes')).toBeDisabled();
  await select(owner, /^Operator /);
  await expect(owner.getByRole('option', { name: /Release lead/ })).toHaveCount(0);
  await name.fill('Final title');
  await criticality.selectOption('medium');
  await sensitivity.selectOption('confidential');
  await submit('Save changes').click();
  const updated = row('Final title');
  await expect(updated).toContainText('Medium');
  await expect(updated).toContainText('Confidential');
  await expect(updated).toContainText('Operator');
  await expect(updated).not.toContainText('Inactive owner');
  // Delay the owner directory until the role changes. Both the pending read and
  // the write must be refused, with one clear next step in the editor.
  const releaseDirectory = Promise.withResolvers<void>();
  const deniedDirectory = page.waitForResponse(
    (response) => response.url().endsWith(route + 'services.owners') && response.status() === 403
  );
  await page.route(
    '**' + route + 'services.owners',
    async (request) => {
      await releaseDirectory.promise;
      await request.continue();
    },
    { times: 1 }
  );
  try {
    await button('Edit service').click();
    await name.fill('Rejected');
    await desk.owner`update accounts set role='member' where id=${operator}`;
  } finally {
    releaseDirectory.resolve();
  }
  await deniedDirectory;
  await expect(dialog.getByRole('alert')).toBeVisible();
  const deniedWrite = page.waitForResponse(
    (response) => response.url().endsWith(route + 'services.edit') && response.status() === 403
  );
  await submit('Save changes').click();
  await deniedWrite;
  await expect(dialog.getByRole('alert')).toHaveText([
    'You can’t change services with your current access. Reload the page to check your permissions.',
  ]);
  await expect(submit('Save changes')).toHaveCount(0);
  await expect(owner).toHaveCount(0);
  await expect(submit('Cancel')).toBeEnabled();
  await expect(submit('Reload page')).toBeFocused();
  await Promise.all([page.waitForEvent('load'), submit('Reload page').click()]);
  await expect(updated).toBeVisible();
  for (const control of ['Register service', 'Edit service', 'Add workspace', 'Archive']) {
    await expect(button(control)).toHaveCount(0);
  }
  await button('View workspaces').click();
  await expect(linked).toContainText(pair.workspace);
  await expect(button('Remove workspace')).toHaveCount(0);
  await action(linked, 'Latest receipt').click();
  await expect(dialog).toContainText('src/forms.ts');
  await submit('Close').click();
  await unassigned();
  await expect(page.getByRole('heading', { name: other.workspace })).toBeVisible();
  await expect(button('Assign workspace')).toHaveCount(0);
  for (const method of ['services.register', 'services.owners']) {
    expect(
      (
        await post(
          method,
          method === 'services.register' ? { ...overview, owner_account_id: operator } : {}
        )
      ).status()
    ).toBe(403);
  }
});

test('paged catalog and workspace directory retain the chosen page until refresh, filter or assignment', async ({
  page,
  desk,
}) => {
  const { button, submit, unassigned, dialog, search, api, importReport, open, main, linked } =
    catalog(page, desk.origin);
  await desk.owner`insert into services(name,owner_account_id,criticality,sensitivity,changed_by)
   select 'Service '||n,${desk.accountId},'low','internal',${desk.accountId} from generate_series(1,22)n`;
  for (let i = 0; i < 21; i++)
    await importReport({ ...pair, workspace: 'packages/area-' + String(i) }, false);
  await open();
  const items = main.getByRole('listitem');
  await expect(items).toHaveCount(8);
  await expect(button('Previous page')).toBeDisabled();
  await button('Next page').click();
  await expect(button('Previous page')).toBeEnabled();
  await button('Next page').click();
  await expect(items).toHaveCount(6);
  await expect(button('Next page')).toBeDisabled();
  await button('Previous page').click();
  await expect(items).toHaveCount(8);
  await search.fill('Service 22');
  await expect(items).toHaveCount(1);
  await button('Add workspace').click();
  await submit('Next page').click();
  const scope = dialog.getByLabel('Workspace', { exact: true });
  await expect(scope.getByRole('option')).toHaveCount(2);
  await scope.selectOption({ index: 1 });
  await submit('Previous page').click();
  await expect(scope.getByRole('option')).toHaveCount(22);
  await expect(submit('Add workspace')).toBeEnabled();
  await submit('Cancel').click();
  await unassigned();
  await expect(items).toHaveCount(20);
  await button('Next page').click();
  await expect(items).toHaveCount(1);
  await button('Previous page').click();
  await expect(items).toHaveCount(20);
  await action(items.first(), 'Assign workspace').click();
  await submit('Next page').click();
  const service = dialog.getByLabel('Service', { exact: true });
  await expect(service.getByRole('option')).toHaveCount(3);
  await service.selectOption({ index: 1 });
  await submit('Assign workspace').click();
  await expect(linked.getByRole('listitem')).toHaveCount(1);
  const current = serviceReference.parse(
    z
      .object({ items: z.array(serviceReference) })
      .parse(await api('services.list', { q: await search.inputValue() })).items[0]
  );
  let ref = current;
  const available = z
    .object({ items: z.array(z.object({ workspace: z.object({ text: z.string() }) })) })
    .parse(await api('services.workspaces', { limit: 30 }));
  expect(available.items).toHaveLength(20);
  for (const item of available.items) {
    ref = serviceReference.parse(
      await api('services.membership', {
        ...ref,
        ...pair,
        workspace: item.workspace.text,
        action: 'add',
      })
    );
  }
  await button('Refresh').click();
  await button('View workspaces').click();
  await expect(linked.getByRole('listitem')).toHaveCount(20);
  await action(linked, 'Next page').click();
  await expect(linked.getByRole('listitem')).toHaveCount(1);
  await action(linked, 'Previous page').click();
  await expect(linked.getByRole('listitem')).toHaveCount(20);
  expect(await page.evaluate(width)).toBe(true);
});

test('long labels, root folders, retriable picker and scoped reads, and fresh component reports over older issues', async ({
  page,
  desk,
}) => {
  const { api, importReport, open, dialog, button, submit, linked, owner, main, unassigned, name } =
    catalog(page, desk.origin);
  const root = { ...pair, workspace: '.' };
  const longest = {
    repository: 'repo/' + 'a'.repeat(95),
    workspace: 'packages/' + 'w'.repeat(291),
  };
  await importReport(root);
  await desk.owner`update intake_reports set created_at=now()-interval '8 days'`;
  await importReport(root, false);
  await importReport(longest, false);
  const scopes = [
    { workspace: 'empty', report: { format: 'issues-v1', tool: 'Quality', issues: [] } },
    {
      workspace: 'partial',
      report: {
        version: '2.1.0',
        runs: [{ tool: { driver: { name: 'Quality' } }, results: [{ kind: 'pass' }] }],
      },
    },
  ];
  for (const { workspace, report } of scopes) {
    const data = {
      ...pair,
      workspace,
      branch: 'main',
      commit_sha: 'b'.repeat(40),
      report: JSON.stringify(report),
    };
    const digest = z.object({ digest: z.string() }).parse(await api('intake.preview', data)).digest;
    await api('intake.apply', { ...data, digest });
  }
  await open();
  await unassigned();
  await expect(main.getByRole('heading', { name: 'Repository root' })).toBeVisible();
  await expect(main).toContainText('Issue report over seven days old');
  await expect(main).toContainText('Latest issue report was empty');
  await expect(main).toContainText('Latest issue report skipped entries');
  expect(await page.evaluate(width)).toBe(true);
  await page.route('**' + route + 'services.owners', (route) => route.abort(), { times: 1 });
  await button('Register service').click();
  await expect(dialog.getByRole('alert')).toBeVisible();
  await submit('Retry').click();
  await select(owner, /^Operator /);
  await name.fill('S'.repeat(80));
  await submit('Register service').click();
  await button('Add workspace').click();
  await select(dialog.getByLabel('Workspace', { exact: true }), /packages\/www/);
  await expect(dialog).toContainText(longest.workspace);
  expect(await dialog.evaluate((e) => e.scrollWidth <= e.clientWidth + 1)).toBe(true);
  await submit('Add workspace').click();
  await expect(linked).toContainText(longest.workspace);
  expect(await page.evaluate(width)).toBe(true);
  await button('Hide workspaces').click();
  await page.route('**' + route + 'services.workspaces', (route) => route.abort(), { times: 1 });
  await button('View workspaces').click();
  await expect(linked.getByRole('alert')).toBeVisible();
  await action(linked, 'Retry').click();
  await expect(linked).toContainText(longest.repository);
});

test('service views keep keyboard focus, selection, current results and one primary action', async ({
  page,
  desk,
}) => {
  const { api, importReport, open, main, button, row, linked } = catalog(page, desk.origin);
  await importReport();
  await importReport(other, false);
  await api('services.register', {
    ...overview,
    owner_account_id: desk.accountId,
    initial_workspace: pair,
  });
  await open();
  const service = row(overview.name);
  const primary = main.locator('button[data-variant=primary]');
  const available = main.getByRole('button', { name: 'Unassigned workspaces (1)' });
  const catalogView = button('Service catalog');
  const refresh = button('Refresh');
  await expect(service).toContainText('Last report');
  await expect(service.locator('time')).toContainText('UTC');
  await expect(primary).toHaveText('Register service');
  await expect(catalogView).toHaveAttribute('aria-pressed', 'true');
  await catalogView.focus();
  await page.keyboard.press('Tab');
  await expect(available).toBeFocused();
  await expect(available).toHaveCSS('outline-width', '2px');
  await page.keyboard.press('Space');
  await expect(available).toHaveAttribute('aria-pressed', 'true');
  await expect(available).toBeFocused();
  await expect(main.getByRole('heading', { name: other.workspace })).toBeVisible();
  await expect(primary).toHaveText('Register service');
  await page.keyboard.press('Shift+Tab');
  await expect(catalogView).toBeFocused();
  await page.keyboard.press('Enter');
  const view = button('View workspaces');
  await view.focus();
  await page.keyboard.press('Enter');
  const hide = button('Hide workspaces');
  await expect(hide).toBeFocused();
  await expect(hide).toHaveAttribute('aria-expanded', 'true');
  await expect(linked).toContainText(pair.workspace);
  await expect(hide).toHaveAttribute('aria-controls', (await linked.getAttribute('id')) ?? '');
  await page.keyboard.press('Space');
  await expect(view).toHaveAttribute('aria-expanded', 'false');
  await expect(view).toBeFocused();

  const gate = Promise.withResolvers<void>();
  await page.route(
    '**' + route + 'services.list',
    async (route) => {
      await gate.promise;
      await route.continue();
    },
    { times: 1 }
  );
  await refresh.focus();
  await page.keyboard.press('Enter');
  try {
    await expect(refresh).toHaveAttribute('aria-busy', 'true');
    await expect(refresh).toBeFocused();
    await expect(main.getByText(/Refreshing services/)).toBeVisible();
    await expect(service).toBeVisible();
  } finally {
    gate.resolve();
  }
  await expect(refresh).toBeEnabled();
  await expect(service).toBeVisible();
  await expect(main.getByText(/Refreshing services/)).toHaveCount(0);
  const touch = await page.evaluate(
    () => matchMedia('(pointer: coarse), (max-width:640px)').matches
  );
  if (touch) {
    const small = await main.locator('input,select,button,a[href]').evaluateAll(
      (fields) =>
        fields.filter((item) => {
          const bounds = item.getBoundingClientRect();
          return bounds.height > 0 && (bounds.height < 44 || bounds.width < 44);
        }).length
    );
    expect(small).toBe(0);
  }
  expect(await page.evaluate(width)).toBe(true);
});

test('cancel a denied service edit without resubmitting or changing the catalog', async ({
  page,
  desk,
}) => {
  const { api, open, row, button, name, submit, dialog } = catalog(page, desk.origin);
  await api('services.register', { ...overview, owner_account_id: desk.accountId });
  await open();
  const edit = button('Edit service');
  const owners = page.waitForResponse((r) => r.url().endsWith(route + 'services.owners') && r.ok());
  await edit.click();
  await owners;
  await name.fill('Unsaved name');
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  let saves = 0;
  page.on('request', (request) => {
    if (request.url().endsWith(route + 'services.edit')) saves++;
  });
  await submit('Save changes').click();
  await expect(submit('Reload page')).toBeFocused();
  await expect(dialog.getByRole('alert')).toHaveCount(1);
  await submit('Cancel').click();
  await expect(dialog).toHaveCount(0);
  await expect(edit).toBeFocused();
  await page.reload();
  await expect(row(overview.name)).toBeVisible();
  await expect(row('Unsaved name')).toHaveCount(0);
  await expect(edit).toHaveCount(0);
  expect(saves).toBe(1);
});

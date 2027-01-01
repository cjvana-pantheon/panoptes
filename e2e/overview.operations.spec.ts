import AxeBuilder from '@axe-core/playwright';
import { invoke, type Ctx } from '@panoptes/capabilities';
import type { Sql } from '@panoptes/db';
import type { Page } from '@playwright/test';
import { z } from 'zod';
import { test, expect, waitForDestination } from './desk.js';

const repo = 'demo/store';
const web = 'apps/web';
const other = 'apps/mobile';
const commit = 'c'.repeat(40);
type Desk = { app: Sql; accountId: string; owner: Sql; origin: string };
const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true });
const link = (page: Page, name: string | RegExp) =>
  page.getByRole('main').getByRole('link', { name, exact: typeof name === 'string' });
const label = (page: Page, name: string) => page.getByLabel(name, { exact: true });
const heading = (page: Page, name: string) => page.getByRole('heading', { name, exact: true });
async function fits(page: Page) {
  await expect
    .poll(() => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth))
    .toBeLessThanOrEqual(1);
}

function context(desk: Desk, age = 0): Ctx {
  const then = new Date(Date.now() - age * 86400000);
  return {
    db: desk.app,
    actor: { kind: 'account', id: desk.accountId, scopes: ['admin'] },
    now: () => then,
  };
}
async function upload(desk: Desk, workspace: string, contents: object, age = 0, branch = 'main') {
  const ctx = context(desk, age);
  const data = {
    repository: repo,
    workspace,
    branch,
    report: JSON.stringify(contents),
    commit_sha: workspace === web ? commit : 'b'.repeat(40),
  };
  const { digest } = z
    .object({ digest: z.string() })
    .parse(await invoke(ctx, 'intake.preview', data));
  await invoke(ctx, 'intake.apply', { ...data, digest });
}
function issues(...names: string[]) {
  return {
    format: 'issues-v1',
    tool: 'Styles',
    issues: names.map((rule, index) => ({
      rule,
      path: 'src/toolbar.tsx',
      line: index + 1,
      severity: 'high',
    })),
  };
}
async function summaryData(desk: Desk) {
  await upload(desk, web, issues('spacing', 'labels'));
  const ctx = context(desk);
  const [active] = await desk.app`select id from findings where rule_id='ci:spacing'`;
  const [closed] = await desk.app`select id from findings where rule_id='ci:labels'`;
  await invoke(ctx, 'findings.assign', {
    id: z.guid().parse(active?.id),
    owner_account_id: desk.accountId,
  });
  await invoke(ctx, 'findings.triage', {
    id: z.guid().parse(closed?.id),
    status: 'fixed',
    reason: 'Confirmed',
  });
  await desk.app`insert into cases(title,severity,written_by_kind,opened_at,updated_at,last_alert_at)
 values('Review color choices','critical','system',now()-interval '10 days',now(),now())`;
}
async function workspaceData(desk: Desk) {
  await upload(desk, web, issues('spacing'), 40);
  const [active] = await desk.app`select id from findings where rule_id='ci:spacing'`;
  await invoke(context(desk), 'findings.assign', {
    id: z.guid().parse(active?.id),
    owner_account_id: desk.accountId,
  });
  await upload(desk, other, issues('errors'));
  const bill = (components: object[]) => ({
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    components,
  });
  const common = { name: 'shared-ui', version: '2.3.4', type: 'library' };
  const parts = Array.from({ length: 11 }, (_, i) => ({
    name: 'color-part-' + i,
    version: '1.2.3',
    type: 'library',
  }));
  await upload(desk, web, bill([...parts, common]));
  await upload(desk, web, bill([common]), 0, 'preview');
  await upload(desk, '.', bill([common]));
  await upload(desk, other, bill([{ ...common, version: '2.3.40' }]));
  for (let i = 0; i < 9; i++) await upload(desk, 'packages/panel-' + i, issues());
  await desk.owner`update intake_reports set created_at=now()-interval '8 days' where workspace='packages/panel-1'`;
  // A local fixture connects the workspace to a known report commit. No collector is running.
  await desk.app`insert into provider_feeds(source,provider,label,configured,created_at,next_attempt_at,last_ok_at,deployment_at,commit_sha)
 values('provider-github','github','Sample release',true,now(),now(),now(),now(),${commit})`;
}

async function pauseOnce(page: Page, operation: string) {
  const release = Promise.withResolvers<void>();
  await page.route(
    '**/capabilities/' + operation,
    async (route) => {
      await release.promise;
      await route.abort();
    },
    { times: 1 }
  );
  return release.resolve;
}
async function retry(page: Page, release: () => void, msg = 'Loading') {
  try {
    await expect(page.getByRole('status').filter({ hasText: msg })).toBeVisible();
  } finally {
    release();
  }
  await expect(page.getByRole('alert')).toContainText('The request failed');
  await button(page, 'Retry').click();
}

test('count only feeds with both a fresh read and a recent checkpoint', async ({ page, desk }) => {
  await desk.app`insert into provider_feeds(source,provider,label,configured,created_at,next_attempt_at,last_ok_at,collected_through)
    values ('provider-github','github','Sample updates',true,now(),now(),now(),now()-interval '2 hours')`;
  await page.goto(desk.origin + '/overview');
  const feeds = link(page, /Feeds updated in 15 min/);
  await expect(feeds).toContainText('0 of 1');
  await desk.app`update provider_feeds set collected_through=now() where source='provider-github'`;
  await button(page, 'Refresh').press('Enter');
  await expect(feeds).toContainText('1 of 1');
  await feeds.click();
  await expect(heading(page, 'Integrations')).toBeVisible();
  await expect(page.getByText('Sample updates', { exact: true })).toBeVisible();
});

test('empty summary and workspace import links, loading, retry and refresh', async ({
  page,
  desk,
}) => {
  const release = await pauseOnce(page, 'overview.get');
  await page.goto(desk.origin + '/overview');
  await retry(page, release, 'Loading workspace summary...');
  await expect(heading(page, 'Connect your first workspace')).toBeVisible();
  await expect(page.getByText('No open findings or cases')).toBeVisible();
  await expect(page.getByText('No findings opened or closed in this period.')).toBeVisible();
  await button(page, 'View daily totals').press('Enter');
  await expect(page.getByRole('table').locator('tbody tr')).toHaveCount(14);
  await button(page, 'Hide daily totals').press('Space');
  await expect(page.getByRole('table')).toHaveCount(0);
  await fits(page);
  await link(page, 'Import a report').press('Enter');
  await expect(heading(page, 'CI reports')).toBeVisible();
  const list = await pauseOnce(page, 'workspaces.list');
  await page.goto(desk.origin + '/workspaces');
  await retry(page, list);
  await expect(page.getByText('Import a CI report to add your first workspace.')).toBeVisible();
  await link(page, 'Import a report').click();
  await expect(heading(page, 'CI reports')).toBeVisible();
  await page.goBack();
  await expect(page.getByText('Import a CI report to add your first workspace.')).toBeVisible();
  await upload(desk, web, issues('labels'));
  await button(page, 'Refresh').click();
  await expect(heading(page, web)).toBeVisible();
  await page.reload();
  await expect(heading(page, web)).toBeVisible();
  await fits(page);
});

test('overview totals and chart, exact queue state, review links and recently received reports', async ({
  page,
  desk,
}) => {
  await page.goto(desk.origin + '/overview');
  await expect(heading(page, 'Connect your first workspace')).toBeVisible();
  await summaryData(desk);
  await button(page, 'Refresh').click();
  await expect(
    page.getByRole('figure', { name: '2 opened and 1 closed over 14 days' })
  ).toBeVisible();
  await expect(heading(page, 'Connect your first workspace')).toHaveCount(0);
  await button(page, 'View daily totals').press('Enter');
  const dayRows = page.getByRole('table').locator('tbody tr');
  await expect(dayRows).toHaveCount(14);
  expect(
    (await dayRows.locator('td:first-of-type').allTextContents()).reduce((a, v) => a + Number(v), 0)
  ).toBe(2);
  expect(
    (await dayRows.locator('td:last-of-type').allTextContents()).reduce((a, v) => a + Number(v), 0)
  ).toBe(1);
  await button(page, 'Hide daily totals').click();
  await fits(page);
  for (const [metric, queue, due, caseCount, findingCount] of [
    [/Open work 2 2 high or critical/, 'All work', '', 1, 1],
    [/Overdue 1 Check deadlines/, 'All work', 'overdue', 1, 0],
    [/Assigned to me 1 Open my queue/, 'Mine', '', 0, 1],
    [/Unassigned 1 Find an owner/, 'Unassigned', '', 1, 0],
  ] as const) {
    await page.getByRole('button', { name: metric }).press('Enter');
    await expect(button(page, queue)).toHaveAttribute('aria-pressed', 'true');
    await expect(label(page, 'Due')).toHaveValue(due);
    await expect(link(page, 'Review color choices')).toHaveCount(caseCount);
    await expect(link(page, 'Styles / spacing')).toHaveCount(findingCount);
    if (due) {
      await page.reload();
      await expect(label(page, 'Due')).toHaveValue('overdue');
      await expect(button(page, 'All work')).toHaveAttribute('aria-pressed', 'true');
      await expect(link(page, 'Review color choices')).toBeVisible();
    }
    await page.goBack();
  }
  await link(page, 'My work').click();
  await expect(button(page, 'Mine')).toHaveAttribute('aria-pressed', 'true');
  await page.goBack();
  for (const name of ['Review color choices', 'Styles / spacing']) {
    await link(page, new RegExp('^' + name)).click();
    await waitForDestination(heading(page, name));
    await expect(heading(page, name)).toBeVisible();
    await page.goBack();
  }
  for (const [where, target] of [
    [/New alerts 0/, 'Alerts'],
    [/Open cases 1/, 'Cases'],
    [/Drafts to review 0/, 'Investigations'],
    [/Awaiting approval 0/, 'Response'],
    [/Workspaces in 1 repository 1/, 'Workspaces'],
    [/Feeds updated in 15 min/, 'Integrations'],
    [/Events in 24 hours/, 'Events'],
    [/Active rules/, 'Detections'],
    [/Failed jobs in 24 hours/, 'Jobs'],
    [/^CI reports$/, 'CI reports'],
  ] as const) {
    await link(page, where).click();
    await waitForDestination(heading(page, target));
    await expect(heading(page, target)).toBeVisible();
    await page.goBack();
  }
  await page.getByRole('button', { name: /demo\/store \/ apps\/web/ }).press('Enter');
  await expect(button(page, 'All workspaces')).toBeVisible();
  await expect(label(page, 'Repository')).toHaveValue(repo);
  await expect(label(page, 'Workspace folder')).toHaveValue(web);
  await page.reload();
  await expect(label(page, 'Workspace folder')).toHaveValue(web);
});

test('workspaces, filters, deadlines, component selection and scoped navigation', async ({
  page,
  desk,
}) => {
  await workspaceData(desk);
  await page.goto(desk.origin + '/workspaces');
  const list = page.getByRole('main').getByRole('heading', { level: 2 });
  const path = label(page, 'Repository or path');
  const component = label(page, 'Component or version');
  const show = label(page, 'Show');
  const search = button(page, 'Search');
  await expect(list).toHaveCount(10);
  const first = await list.allTextContents();
  await button(page, 'Next page').click();
  await expect(list).toHaveCount(2);
  expect(new Set([...first, ...(await list.allTextContents())]).size).toBe(12);
  await button(page, 'Previous page').click();
  await expect(list).toHaveText(first);
  await path.fill('ignored%');
  await path.press('Enter');
  await expect(page.getByText(/No matching workspaces/)).toBeVisible();
  await button(page, 'Clear').click();
  await expect(list).toHaveCount(10);
  await component.fill('2.3.4');
  await search.click();
  await expect(list).toHaveCount(3);
  await button(page, 'Clear').click();
  for (const [value, workspace] of [
    ['late', web],
    ['unassigned', other],
    ['stale', 'packages/panel-1'],
  ] as const) {
    await show.selectOption(value);
    await search.click();
    await expect(list).toHaveText([workspace]);
  }
  await expect(page.getByText(/Stale report/)).toBeVisible();
  await show.selectOption('all');
  await path.fill('APPS/WEB');
  await search.click();
  await expect(list).toHaveText([web]);
  await expect(page.getByText(/Finding owners.*Operator/)).toBeVisible();
  await expect(page.getByText(/1 deployment feed matches/)).toBeVisible();
  await expect(page.locator('main dl dd')).toHaveText(['1', '1', '1', '0', '12', '3']);
  await fits(page);
  const release = await pauseOnce(page, 'workspaces.components');
  await button(page, 'View components').press('Enter');
  const dialog = page.getByRole('dialog');
  await retry(page, release);
  const entries = dialog.getByRole('listitem');
  await expect(entries).toHaveCount(10);
  const names = await entries.allTextContents();
  await dialog.getByRole('button', { name: 'Next page' }).click();
  await expect(entries).toHaveCount(2);
  expect(new Set([...names, ...(await entries.allTextContents())]).size).toBe(12);
  await dialog.getByRole('button', { name: 'Previous page' }).click();
  await expect(entries).toHaveText(names);
  const filter = label(page, 'Filter components');
  await filter.fill('missing');
  await button(page, 'Filter').click();
  await expect(dialog.getByText('No matching components.')).toBeVisible();
  await button(page, 'Reset').click();
  await expect(entries).toHaveCount(10);
  await filter.fill('SHARED-UI');
  await filter.press('Enter');
  await expect(entries).toHaveCount(1);
  await expect(entries.first()).toContainText('2 inventories here');
  await expect(entries.first()).toContainText('2 workspaces in total');
  await fits(page);
  await dialog.getByRole('button', { name: /shared-ui@2.3.4/ }).click();
  await expect(dialog).toHaveCount(0);
  await expect(label(page, 'Exact component')).toHaveValue('library / shared-ui@2.3.4');
  await expect(list).toHaveCount(2);
  await expect(heading(page, 'Repository root')).toBeVisible();
  await expect(heading(page, web)).toBeVisible();
  await label(page, 'Exact component').fill('2.3.4');
  await expect(component).toHaveValue('2.3.4');
  await search.click();
  await expect(list).toHaveCount(3);
  await button(page, 'Clear').click();
  await path.fill(web);
  await path.press('Enter');
  await expect(list).toHaveText([web]);
  await button(page, 'View components').click();
  await button(page, 'Close').click();
  await expect(dialog).toHaveCount(0);
  await button(page, 'View components').click();
  await page.keyboard.press('Escape');
  await expect(dialog).toHaveCount(0);
  await button(page, 'View findings').click();
  await expect(label(page, 'Repository')).toHaveValue(repo);
  await expect(page.getByRole('textbox', { name: 'Workspace', exact: true })).toHaveValue(web);
  await expect(link(page, 'Styles / spacing')).toBeVisible();
  await page.goBack();
  await path.fill(web);
  await search.click();
  await expect(list).toHaveText([web]);
  await button(page, 'View CI reports').click();
  await expect(label(page, 'Repository')).toHaveValue(repo);
  await expect(label(page, 'Workspace folder')).toHaveValue(web);
  await page.goBack();
  await path.fill(web);
  await search.click();
  await expect(list).toHaveText([web]);
  await link(page, 'View integrations').click();
  await expect(heading(page, 'Integrations')).toBeVisible();
  await page.goBack();
  await page.reload();
  await expect(path).toHaveValue(web);
  await expect(list).toHaveText([web]);
  await button(page, 'Clear').click();
  await expect(list).toHaveCount(10);
});

test('index empty state links to intake, restores history and retries a delayed failure', async ({
  desk,
  page,
}) => {
  await page.goto(desk.origin + '/workspaces');
  const release = await pauseOnce(page, 'workspaces.packages');
  await button(page, 'Component index').press('Enter');
  await retry(page, release);
  await expect(page.getByText(/No components yet/)).toBeVisible();
  await link(page, 'Import a report').click();
  await expect(heading(page, 'CI reports')).toBeVisible();
  await page.goBack();
  await expect(button(page, 'Component index')).toHaveAttribute('aria-pressed', 'true');
  await button(page, 'Workspace list').click();
  await expect(button(page, 'Workspace list')).toHaveAttribute('aria-pressed', 'true');
  await expect(page.getByText(/Import a CI report to add/)).toBeVisible();
});
test('follow a shared component to owners, exact receipts and replacement evidence', async ({
  desk,
  page,
}) => {
  await workspaceData(desk);
  const ctx = context(desk);
  await invoke(ctx, 'services.register', {
    name: 'Checkout',
    owner_account_id: desk.accountId,
    criticality: 'critical',
    sensitivity: 'internal',
    initial_workspace: { repository: repo, workspace: web },
  });
  await desk.owner`update intake_reports set created_at=now()-interval '10 days' where workspace=${web} and branch='main' and format='cyclonedx'`;
  await page.goto(desk.origin + '/workspaces');
  await button(page, 'Component index').click();
  const results = page.getByRole('button', { name: /View workspace map/ });
  await expect(results).toHaveCount(12);
  await fits(page);
  await button(page, 'Next page').click();
  await expect(results).toHaveCount(1);
  await button(page, 'Previous page').click();
  await expect(results).toHaveCount(12);
  const name = label(page, 'Name or version');
  const coverage = label(page, 'Coverage');
  await name.fill('%_');
  await name.press('Enter');
  await expect(page.getByText(/No matching components/)).toBeVisible();
  await button(page, 'Clear').click();
  await expect(results).toHaveCount(12);
  for (const [value, n] of [
    ['unowned', 2],
    ['stale', 12],
    ['shared', 1],
  ] as const) {
    await coverage.selectOption(value);
    await button(page, 'Search').click();
    await expect(results).toHaveCount(n);
  }
  await name.fill('sHaReD');
  await name.press('Enter');
  await expect(results).toContainText('shared-ui');
  await expect(results).toContainText('1 without owner');
  await expect(results).toContainText('1 stale inventory');
  await page.reload();
  await expect(coverage).toHaveValue('shared');
  await expect(name).toHaveValue('sHaReD');
  await results.press('Enter');
  const map = page.getByRole('region', { name: 'Component map' });
  await expect(map).toBeFocused();
  await expect(map).toContainText('2 workspaces');
  await expect(map).toContainText('1 service on this page');
  await expect(map).toContainText('Checkout');
  await expect(map).toContainText('Impact · Critical');
  await expect(map).toContainText('1 of 2 over 7 days old');
  await expect(map).toContainText('Ownership unassigned');
  await expect(map).not.toContainText(other);
  await fits(page);
  const receipt = map.getByRole('button', { name: /Latest inventory.*apps\/web/ });
  await receipt.press('Enter');
  const dialog = page.getByRole('dialog', { name: 'Report receipt' });
  await expect(dialog).toContainText('preview');
  await expect(dialog).toContainText('shared-ui@2.3.4');
  await page.keyboard.press('Escape');
  await expect(receipt).toBeFocused();
  await expect(page).toHaveURL(desk.origin + '/workspaces');
  await page.goBack();
  await expect(coverage).toHaveValue('shared');
  await page.goForward();
  await expect(map).toBeVisible();
  await page.reload();
  await expect(map).toBeVisible();
  await label(page, 'Repository or path').fill(web);
  await button(page, 'Search').click();
  await expect(map.getByRole('listitem')).toHaveCount(1);
  await expect(map).not.toContainText('Ownership unassigned');
  for (const branch of ['main', 'preview'])
    await upload(
      desk,
      web,
      { bomFormat: 'CycloneDX', specVersion: '1.7', components: [] },
      0,
      branch
    );
  await button(page, 'Refresh').click();
  await expect(page.getByText(/No matching workspaces/)).toBeVisible();
  await expect(map).toHaveCount(0);
  await button(page, 'Component index').click();
  await button(page, 'Refresh').click();
  await expect(results).toHaveCount(2);
});
for (const theme of ['light', 'dark'] as const)
  test(
    'read the component index and map under a ' +
      theme +
      ' device preference with long labels and an inactive owner',
    async ({ desk, page }) => {
      await page.emulateMedia({ colorScheme: theme });
      const long = 'example-long-name-'.repeat(9);
      const workspace = 'packages/' + long;
      await upload(desk, workspace, {
        bomFormat: 'CycloneDX',
        specVersion: '1.7',
        components: [
          {
            name: long,
            group: '@' + long,
            version: '4.0.0',
            type: 'library',
            purl: 'pkg:npm/demo@4.0.0',
          },
        ],
      });
      const ctx = context(desk);
      const staff = z.object({ id: z.guid() }).parse(
        await invoke(ctx, 'accounts.create', {
          display_name: 'Taylor',
          email: 'taylor@example.test',
          role: 'member',
        })
      );
      await invoke(ctx, 'services.register', {
        name: 'Platform',
        owner_account_id: staff.id,
        criticality: 'high',
        sensitivity: 'internal',
        initial_workspace: { repository: repo, workspace },
      });
      await desk.owner`update accounts set disabled_at=now() where id=${staff.id}`;
      await page.goto(desk.origin + '/workspaces');
      await button(page, 'Component index').click();
      const result = page.getByRole('button', { name: /View workspace map/ });
      await expect(result).toContainText('1 without owner');
      async function check() {
        await fits(page);
        const a11y = await new AxeBuilder({ page })
          .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
          .analyze();
        expect(
          a11y.violations.map((v) => [v.id, v.nodes[0]?.target, v.nodes[0]?.failureSummary])
        ).toEqual([]);
      }
      await check();
      await result.click();
      const map = page.getByRole('region', { name: 'Component map' });
      await expect(map).toContainText('Taylor · Inactive owner');
      await expect(map).toBeFocused();
      const mast = await page.getByRole('banner').boundingBox();
      if (!mast) throw Error('Missing application header.');
      for (const name of ['Workspace list', 'Component index', 'Search', 'Clear']) {
        const control = button(page, name);
        const area = await control.boundingBox();
        if (!area) throw Error('Missing ' + name);
        expect(area.y, name).toBeGreaterThanOrEqual(mast.y + mast.height - 1);
        expect(area.height, name).toBeGreaterThanOrEqual(24);
      }
      await check();
      if (page.viewportSize()?.width === 390) {
        for (const viewport of [
          { width: 320, height: 710 },
          { width: 320, height: 568 },
          { width: 568, height: 320 },
        ]) {
          await page.setViewportSize(viewport);
          await button(page, 'Component index').click();
          await result.press('Enter');
          await expect(map).toBeFocused();
          await expect(map).toBeInViewport();
          const header = await page.getByRole('banner').boundingBox();
          const detail = await map.boundingBox();
          if (!header || !detail) throw Error('Missing header or component map.');
          expect(detail.y).toBeGreaterThanOrEqual(header.y + header.height - 1);
          expect(detail.y).toBeLessThan(viewport.height - 80);
          for (const action of ['Search', 'Clear']) {
            const bounds = await button(page, action).boundingBox();
            if (!bounds) throw Error('Missing ' + action);
            expect(bounds.y, action).toBeGreaterThanOrEqual(header.y + header.height);
            expect(bounds.y + bounds.height, action).toBeLessThanOrEqual(detail.y);
          }
          await check();
        }
      }
    }
  );

test('inspection matches the UTC totals and keeps the period on return and reload', async ({
  page,
  desk,
}) => {
  await summaryData(desk);
  await page.goto(desk.origin + '/overview');
  const slider = page.getByRole('slider', { name: 'Inspect daily activity' });
  const chart = page.getByRole('region', { name: 'Finding activity' });
  await expect(slider).toHaveAttribute('max', '13');
  const delayed = await pauseOnce(page, 'overview.get');
  await button(page, '30d, 30 days').click();
  try {
    await expect(chart).toHaveAttribute('aria-busy', 'true');
    await expect(chart).toContainText('Last 14 days · UTC · Updating 30 days');
    await expect(slider).toHaveAttribute('max', '13');
  } finally {
    delayed();
  }
  await expect(page.getByRole('alert')).toContainText('The request failed');
  await button(page, 'Retry').click();
  await expect(slider).toHaveAttribute('max', '29');
  await expect(button(page, '30d, 30 days')).toHaveAttribute('aria-pressed', 'true');
  await button(page, 'View daily totals').click();
  const lines = chart.getByRole('table').locator('tbody tr');
  await expect(lines).toHaveCount(30);
  for (const i of [0, 14, 29]) {
    await slider.press(i === 29 ? 'End' : 'Home');
    if (i === 14) for (let a = 0; a < 14; a++) await slider.press('ArrowRight');
    const [date, opened, closed] = await lines.nth(i).locator('th,td').allTextContents();
    if (!date) throw new Error('Expected a day label.');
    await expect(slider).toHaveValue(String(i));
    await expect(slider).toHaveAttribute(
      'aria-valuetext',
      date + ', ' + opened + ' opened, ' + closed + ' closed'
    );
    await expect(chart.locator('.history-tip')).toContainText(date);
    await expect(chart.locator('.history-day[data-active=true]')).toHaveCount(1);
    for (const [name, tally] of [
      ['opened', opened],
      ['closed', closed],
    ]) {
      await expect(
        chart
          .locator('.history-day')
          .nth(i)
          .locator('[data-series="' + name + '"]')
      ).toHaveJSProperty('hidden', tally === '0');
    }
  }
  await button(page, 'Hide daily totals').click();
  await page.reload();
  await expect(slider).toHaveAttribute('max', '29');
  await page.getByRole('button', { name: 'Low 0 view work' }).click();
  await expect(label(page, 'Severity')).toHaveValue('low');
  await page.goBack();
  await expect(slider).toHaveAttribute('max', '29');
  await expect(button(page, '30d, 30 days')).toHaveAttribute('aria-pressed', 'true');
  await button(page, '7d, 7 days').click();
  await expect(slider).toHaveAttribute('max', '6');
  await expect(slider).toHaveValue('6');
  await page.setViewportSize({ width: 320, height: 760 });
  await page.addStyleTag({ content: 'html{font-size:200% !important}' });
  await button(page, 'View daily totals').click();
  await fits(page);
  await expect(page.getByRole('link', { name: /Review color choices/ })).toContainText('Overdue');
});

test('draw the UTC samples at their exact heights through crossings, ties and empty days', async ({
  page,
  desk,
}) => {
  const recorded = [
    [0, 0],
    [6, 2],
    [5, 3],
    [2, 5],
    [3, 0],
    [2, 1],
    [6, 6],
  ] as const;
  for (const [i, [opened, closed]] of recorded.entries()) {
    const age = 6 - i;
    if (opened)
      await upload(
        desk,
        web,
        issues(...Array.from({ length: opened }, (_, j) => 'sample-' + i + '-' + j)),
        age
      );
    const toClose =
      await desk.app`select id from findings where status='open' order by id limit ${closed}`;
    for (const row of toClose)
      await invoke(context(desk, age), 'findings.triage', {
        id: z.guid().parse(row.id),
        status: 'fixed',
        reason: 'Verified',
      });
  }
  await page.goto(desk.origin + '/overview');
  await button(page, '7d, 7 days').click();
  const chart = page.getByRole('figure', { name: '24 opened and 17 closed over 7 days' });
  await expect(chart).toBeVisible();
  const track = chart.locator('.history-trace');
  const slider = chart.getByRole('slider');
  await expect(track).toHaveAttribute('viewBox', '0 0 7 6');
  await expect(track.locator('.trace-closed')).not.toHaveCSS('stroke-dasharray', 'none');
  const geometry = await chart.evaluate((node) => {
    const plot = node.querySelector('.history-plot')?.getBoundingClientRect();
    if (!plot) throw new Error('No plot');
    return Array.from(node.querySelectorAll<HTMLElement>('.history-day i'), (marker) => {
      const r = marker.getBoundingClientRect();
      return marker.hidden
        ? null
        : [
            ((r.x + r.width / 2 - plot.x) * 7) / plot.width,
            ((plot.bottom - r.y - r.height / 2) * 6) / plot.height,
          ];
    });
  });
  for (const [s, series] of ['open', 'closed'].entries()) {
    const d = await track.locator('.trace-' + series).getAttribute('d');
    const sections = d
      ?.slice(1)
      .split(' L')
      .map((c) => c.split(' ').map(Number));
    expect(sections).toHaveLength(recorded.length);
    for (const [i, sample] of recorded.entries()) {
      const y = sample[s] ?? 0;
      const g = geometry[i * 2 + s];
      if (!y) expect(g).toBeNull();
      else {
        expect(g?.[0]).toBeCloseTo(i + 0.5, 1);
        expect(g?.[1]).toBeCloseTo(y, 1);
      }
      const segment = sections?.[i] ?? [];
      // Two coordinates per day guarantee a straight segment without control points.
      expect(segment).toEqual([i + 0.5, 6 - y]);
    }
  }
  await expect(track.locator('linearGradient,.trace-fill')).toHaveCount(0);
  const stems = await chart.locator('.sample-stem').evaluateAll((nodes) =>
    nodes.map((node) => {
      const day = node.parentElement?.getBoundingClientRect();
      const stem = node.getBoundingClientRect();
      if (!day) throw new Error('Missing day.');
      return [stem.bottom - day.bottom, (stem.height * 6) / day.height];
    })
  );
  expect(stems).toHaveLength(recorded.length);
  for (const [i, [opened]] of recorded.entries()) {
    expect(stems[i]?.[0]).toBeCloseTo(0, 1);
    expect(stems[i]?.[1]).toBeCloseTo(opened, 1);
  }
  const shared = chart.locator('.history-day[data-active=true][data-equal=true]');
  await expect(shared.locator('[data-series=opened]')).toHaveCSS('border-radius', '50%');
  await expect(shared.locator('[data-series=closed]')).toHaveCSS('border-radius', '2px');
  await slider.scrollIntoViewIfNeeded();
  const rect = await slider.boundingBox();
  if (!rect) throw new Error('Missing plot target');
  await page.mouse.move(rect.x + rect.width / 2, rect.y + rect.height / 2);
  await expect(slider).toHaveAttribute('aria-valuetext', /2 opened, 5 closed$/);
  await button(page, 'View daily totals').click();
  const rows = page.getByRole('table').locator('tbody tr');
  await expect(rows).toHaveCount(7);
  expect(await rows.locator('td').allTextContents()).toEqual(recorded.flat().map(String));
  await page.emulateMedia({ forcedColors: 'active' });
  await expect(track.locator('.trace-fill')).toBeHidden();
  await expect(track.locator('.trace-closed')).not.toHaveCSS('stroke-dasharray', 'none');
  await slider.press('Home');
  await expect(slider).toHaveAttribute('aria-valuetext', /0 opened, 0 closed$/);
  await slider.press('End');
  await expect(slider).toHaveAttribute('aria-valuetext', /6 opened, 6 closed$/);
  await fits(page);
});

test('docked priority queue fits the first screen and severity controls reflow with the chart', async ({
  page,
  desk,
}) => {
  await summaryData(desk);
  await page.goto(desk.origin + '/overview');
  const item = page.getByRole('link', { name: /Review color choices/ });
  const chart = page.getByRole('region', { name: 'Finding activity' });
  const levels = page.getByRole('region', { name: 'Work by severity' });
  for (const width of [717, 700, 668, 640, 580, 390, 320, 1024, 1440]) {
    await page.setViewportSize({ width, height: 789 });
    await expect(levels.getByRole('button')).toHaveCount(5);
    await expect(item).toBeVisible();
    const c = await chart.boundingBox();
    const s = await levels.boundingBox();
    if (!c || !s) throw new Error('Missing dashboard panel.');
    if (width >= 700) {
      expect(Math.abs(s.y - c.y)).toBeLessThan(1);
      expect(s.x).toBeGreaterThanOrEqual(c.x + c.width);
      await expect(item).toBeInViewport();
    } else if (width <= 640) {
      expect(s.y).toBeGreaterThanOrEqual(c.y + c.height);
      for (const control of await levels.getByRole('button').all()) {
        const bounds = await control.boundingBox();
        expect(bounds?.height).toBeGreaterThanOrEqual(44);
        expect(bounds?.width).toBeGreaterThanOrEqual(44);
      }
    }
    await fits(page);
  }
});

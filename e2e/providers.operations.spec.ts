import { test, expect } from './desk.js';
import { seedActivityJobs, seedProviderCoverage, siteSource } from './providers-fixture.js';

test('provider states, application activity, deployment reports and a scoped event search', async ({
  page,
  desk,
}) => {
  const endpoint = '**/api/v1/capabilities/{providers.list,providers.history,sources.list}';
  const pending = Promise.withResolvers<void>();
  await page.route(endpoint, async (route) => {
    await pending.promise;
    await route.continue();
  });
  await page.goto(desk.origin + '/providers');
  const coverage = page.getByRole('region', { name: 'Feed coverage' });
  const activity = page.getByRole('region', { name: 'Application events' });
  const changes = page.getByRole('region', { name: 'Recent collection changes' });
  const refresh = page.getByRole('button', { name: 'Refresh', exact: true });
  try {
    await expect(coverage.getByText('Loading coverage...')).toBeVisible();
    await expect(activity.getByText('Loading activity...')).toBeVisible();
    await expect(changes.getByText('Loading changes...')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Refreshing...' })).toBeDisabled();
  } finally {
    pending.resolve();
  }
  await expect(coverage.getByText(/Waiting for the worker/)).toBeVisible();
  await expect(activity.getByText('No recent application events.')).toBeVisible();
  await expect(changes.getByText(/No imports/)).toBeVisible();
  await page.unroute(endpoint);
  await page.route(endpoint, (route) => route.abort());
  await refresh.click();
  for (const section of [coverage, activity, changes])
    await expect(section.getByRole('alert')).toBeVisible();
  await page.unroute(endpoint);
  const listEndpoint = '**/api/v1/capabilities/providers.list';
  await page.route(listEndpoint, (route) =>
    route.fulfill({ status: 403, json: { error: { code: 'forbidden' } } })
  );
  await refresh.click();
  await expect(coverage.getByRole('alert')).toContainText('account is not allowed');
  await expect(activity.getByText('No recent application events.')).toBeVisible();
  await page.unroute(listEndpoint);
  await desk.app`insert into provider_feeds(source,provider,label,created_at,next_attempt_at)
    values ('provider-supabase','supabase','supabase',now(),now())`;
  await refresh.click();
  await expect(coverage.getByText(/No feeds are configured/)).toBeVisible();
  await expect(coverage.getByRole('button')).toHaveCount(0);
  await desk.app`update provider_feeds set last_error='invalid_setting'`;
  await refresh.click();
  await expect(coverage.getByText(/No feeds can start/)).toBeVisible();
  await expect(coverage.getByText(/Check the target/)).toBeVisible();
  await desk.app`update provider_feeds set current_scope=false`;
  await seedProviderCoverage(desk.app);
  await refresh.focus();
  await refresh.press('Enter');
  await expect(coverage.getByText(/2 of 6 configured feeds are current/)).toBeVisible();
  for (const text of ['Off', 'Stale', 'Waiting', 'Catching up', 'Needs attention'])
    await expect(coverage.getByText(text, { exact: true })).toBeVisible();
  await expect(coverage.getByText('Current', { exact: true })).toHaveCount(2);
  await expect(coverage.getByText(/Last known result. Deployment failed/)).toBeVisible();
  await expect(coverage.getByText(/No submitted report matches/)).toBeVisible();
  await expect(coverage.getByText(/One submitted report matches/)).toBeVisible();
  await expect(coverage.getByText(/Previous commit/)).toContainText('e'.repeat(40));
  await expect(coverage.getByText(/No recent failure identifies/)).toBeVisible();
  await expect(coverage.getByRole('button', { name: /View events/ })).toHaveCount(6);
  await expect(activity.getByText('Export (1)')).toBeVisible();
  await expect(activity.getByText('Role change (1)')).toBeVisible();
  await expect(activity.getByText(/1 source . Recent/)).toBeVisible();
  await expect(activity.getByText(/1 source . Last seen/)).toBeVisible();
  await expect(changes.getByText(/1 new of 1 eligible event. Deployment changed/)).toBeVisible();
  await expect(changes.getByText(/Verify the selected scope/)).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
    true
  );
  await coverage.getByRole('button', { name: /View events for Netlify Website/ }).click();
  await expect(page).toHaveURL(desk.origin + '/events');
  const search = page.getByRole('region', { name: 'Search events' });
  const source = search.getByLabel('Source', { exact: true });
  await expect(source).toHaveValue(siteSource);
  await expect(search.getByRole('cell', { name: 'deployment_published' })).toBeVisible();
  await expect(search.getByRole('cell', { name: 'deployment_recorded' })).toHaveCount(0);
  await page.reload();
  await expect(source).toHaveValue(siteSource);
  await search.getByRole('button', { name: 'Clear' }).click();
  await expect(source).toHaveValue('');
  await expect(search.getByRole('cell', { name: 'deployment_recorded' })).toBeVisible();
  await search.getByLabel('Action', { exact: true }).selectOption('deployment_published');
  await search.getByRole('button', { name: 'Search', exact: true }).click();
  await expect(search.getByRole('cell', { name: 'deployment_recorded' })).toHaveCount(0);
  await expect(search.getByRole('cell', { name: 'deployment_published' })).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL(desk.origin + '/providers');
  const remaining = await desk.app<
    { source: string; label: string; provider: string }[]
  >`select source,label,provider from provider_feeds where current_scope and configured and source<>${siteSource} order by label`;
  expect(remaining).toHaveLength(5);
  for (const row of remaining) {
    const display =
      row.provider === 'github'
        ? 'GitHub'
        : row.provider === 'supabase'
          ? 'Supabase'
          : 'Cloudflare';
    const link = coverage.getByRole('button', {
      name: 'View events for ' + display + ' ' + row.label,
      exact: true,
    });
    await link.click();
    await expect(source).toHaveValue(row.source);
    if (row.label === 'Archive') {
      await expect(search.getByRole('cell', { name: 'deployment_recorded' })).toBeVisible();
      await expect(search.getByRole('cell', { name: 'deployment_published' })).toHaveCount(0);
    } else await expect(search.getByText(/No event matches this search/)).toBeVisible();
    await page.goBack();
    await expect(page).toHaveURL(desk.origin + '/providers');
  }
  await expect(coverage.getByText('Needs attention', { exact: true })).toBeVisible();
  await desk.app`update provider_feeds set last_error=null,last_ok_at=now(),collected_through=now() where provider='cloudflare'`;
  await refresh.click();
  await expect(coverage.getByText(/3 of 6 configured feeds are current/)).toBeVisible();
  await page.reload();
  await expect(coverage.getByText(/3 of 6 configured feeds are current/)).toBeVisible();
  await expect(changes.getByText(/Verify the selected scope/)).toBeVisible();
});

test('read-only job filters, pagination, refresh, failure and recovery', async ({ page, desk }) => {
  const endpoint = '**/api/v1/capabilities/jobs.list';
  const pending = Promise.withResolvers<void>();
  await page.route(endpoint, async (route) => {
    await pending.promise;
    await route.continue();
  });
  await page.goto(desk.origin + '/jobs');
  const refresh = page.getByRole('button', { name: 'Refresh', exact: true });
  const filter = page.getByRole('group', { name: 'Show jobs in state' });
  const rows = page.getByRole('list', { name: 'Jobs' }).getByRole('listitem');
  const next = page.getByRole('button', { name: 'Next page' });
  const previous = page.getByRole('button', { name: 'Previous page' });
  try {
    await expect(page.getByText('Loading jobs...')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Refreshing...' })).toBeDisabled();
  } finally {
    pending.resolve();
  }
  await expect(page.getByText(/No jobs have been scheduled/)).toBeVisible();
  await page.unroute(endpoint);
  await filter.getByRole('button', { name: 'Failed' }).click();
  await expect(page.getByText('No failed jobs.')).toBeVisible();
  await page.route(endpoint, (route) => route.abort());
  await refresh.click();
  await expect(page.getByRole('alert')).toBeVisible();
  await page.unroute(endpoint);
  await page.route(endpoint, (route) =>
    route.fulfill({ status: 403, json: { error: { code: 'forbidden' } } })
  );
  await refresh.click();
  await expect(page.getByRole('alert')).toContainText('account is not allowed');
  await page.unroute(endpoint);
  await seedActivityJobs(desk.app);
  await refresh.press('Enter');
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText('Stored query failed.');
  await expect(page.getByRole('region', { name: 'Oldest due jobs' })).toContainText(
    'Evaluate activity'
  );
  for (const state of ['Queued', 'Claimed', 'Done', 'All states']) {
    const control = filter.getByRole('button', { name: state, exact: true });
    await control.click();
    await expect(control).toHaveAttribute('aria-pressed', 'true');
    await expect(rows).toHaveCount(state === 'Queued' || state === 'Claimed' ? 1 : 25);
    if (state !== 'All states') await expect(rows.first()).toContainText(state);
  }
  await expect(previous).toBeDisabled();
  const firstJob = rows.first().getByRole('heading');
  await next.press('Enter');
  await expect(rows).toHaveCount(4);
  await expect(next).toBeDisabled();
  await expect(firstJob).toBeFocused();
  await expect(firstJob).toBeInViewport();
  await previous.press('Enter');
  await expect(rows).toHaveCount(25);
  await expect(firstJob).toBeFocused();
  await page.route(endpoint, (route) => route.abort(), { times: 1 });
  await next.click();
  await expect(page.getByRole('alert')).toBeVisible();
  await expect(refresh).toBeFocused();
  await refresh.press('Enter');
  await expect(rows).toHaveCount(4);
  await filter.getByRole('button', { name: 'Failed' }).click();
  await expect(rows).toHaveCount(1);
  await expect(previous).toHaveCount(0);
  await page.reload();
  await expect(rows).toHaveCount(25);
  await expect(filter.getByRole('button', { name: 'All states' })).toHaveAttribute(
    'aria-pressed',
    'true'
  );
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
    true
  );
});

test('paging respects focus changes and filters fit narrow screens', async ({ page, desk }) => {
  await seedActivityJobs(desk.app);
  await page.goto(desk.origin + '/jobs');
  const filter = page.getByRole('group', { name: 'Show jobs in state' });
  const failed = filter.getByRole('button', { name: 'Failed' });
  const jobs = page.getByRole('list', { name: 'Jobs' }).getByRole('listitem');
  await expect(jobs).toHaveCount(25);
  const resume = Promise.withResolvers<void>();
  await page.route(
    '**/api/v1/capabilities/jobs.list',
    async (route) => {
      await resume.promise;
      await route.continue();
    },
    { times: 1 }
  );
  try {
    await page.getByRole('button', { name: 'Next page' }).press('Enter');
    await expect(page.getByText('Loading jobs...')).toBeVisible();
    await failed.focus();
  } finally {
    resume.resolve();
  }
  await expect(jobs).toHaveCount(4);
  await expect(failed).toBeFocused();
  await failed.press('Enter');
  await expect(jobs).toHaveCount(1);
  await expect(jobs.first()).toContainText('Stored query failed.');
  await page.evaluate(() => document.fonts.ready);
  for (const width of [390, 375, 320]) {
    await page.setViewportSize({ width, height: 844 });
    const rects = await filter.getByRole('button').evaluateAll((nodes) =>
      nodes.map((node) => {
        const { x, y, width, height } = node.getBoundingClientRect();
        return { x, y, width, height };
      })
    );
    expect(rects).toHaveLength(5);
    expect(
      rects.every((r) => r.width >= 44 && r.height >= 44 && r.x >= 0 && r.x + r.width <= width)
    ).toBe(true);
    expect(new Set(rects.map((r) => r.y)).size).toEqual(width === 320 ? 3 : 1);
    if (width === 320) {
      expect(rects[0]?.width).toBeGreaterThan((rects[1]?.width ?? 0) * 2);
      expect(rects[1]?.y).toEqual(rects[2]?.y);
      expect(rects[3]?.y).toEqual(rects[4]?.y);
    }
  }
  await page.addStyleTag({ content: 'html { font-size: 150% !important; }' });
  await filter.scrollIntoViewIfNeeded();
  await expect(filter).toBeInViewport();
  await expect(failed).toHaveCSS('font-size', '19.5px');
  expect(
    await filter
      .getByRole('button')
      .evaluateAll((nodes) => nodes.every((node) => node.scrollWidth <= node.clientWidth))
  ).toBe(true);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
    true
  );
});

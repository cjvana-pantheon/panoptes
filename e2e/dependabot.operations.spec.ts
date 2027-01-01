import { createHash } from 'node:crypto';
import type { Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { saveDependabotSnapshot } from '@panoptes/capabilities';
import type { DependabotAlert } from '@panoptes/core/providers';
import type { Sql } from '@panoptes/db';
import { test, expect } from './desk.js';

const endpoint = '**/api/v1/capabilities/dependabot.list';
const reporter = (number: number, state: DependabotAlert['state']): DependabotAlert => ({
  number,
  state,
  package_name: 'sample-' + number,
  ecosystem: 'npm',
  manifest_path: 'apps/portal/package.json',
  severity: 'medium',
  created_at: '2026-01-01T00:00:00.000Z',
  updated_at: '2026-02-01T00:00:00.000Z',
});

async function findIntegrations(page: Page, origin: string, query: string) {
  await page.goto(origin);
  await expect(page.getByRole('heading', { level: 1, name: 'Rundown' })).toBeVisible();
  await page.keyboard.press('Control+k');
  const search = page.getByLabel('Filter pages');
  await expect(search).toBeFocused();
  await search.fill(query);
  const result = page.getByRole('dialog').getByRole('option', { name: 'Integrations' });
  await expect(result).toHaveAttribute('aria-selected', 'true');
  await search.press('Enter');
  await expect(page).toHaveURL(origin + '/providers');
  await expect(page.locator('main')).toBeFocused();
}

async function feed(db: Sql, label: string, alerts?: DependabotAlert[]) {
  const repository = 'sample/' + label.toLowerCase();
  const source =
    'provider-dependabot-' + createHash('sha256').update(repository).digest('hex').slice(0, 16);
  await db`insert into provider_feeds(source,provider,label,configured,created_at,next_attempt_at)
    values (${source},'dependabot',${label},true,now(),now())`;
  if (alerts) {
    const checkedAt = new Date();
    await db.begin(async (tx) => {
      const inserted = await saveDependabotSnapshot(tx, { source, repository, checkedAt, alerts });
      await tx`update provider_feeds set collected_through=${checkedAt}, last_ok_at=${checkedAt},
        last_received=${alerts.length}, last_inserted=${inserted}, inserted_total=${inserted} where source=${source}`;
      const result = tx.json({
        provider: 'dependabot',
        inserted,
        received: alerts.length,
        revision_changed: false,
        error: null,
      });
      await tx`insert into audit_log(at,actor_kind,capability,target_kind,target_id,outcome,args) values
        (${checkedAt},'system','providers.collect','provider_feed',${source},'ok',${result})`;
    });
  }
  return source;
}

test('saved history, keyboard filters, paging and a round trip to a linked finding', async ({
  page,
  desk,
}) => {
  const source = await feed(desk.app, 'Atlas', [
    reporter(1, 'open'),
    ...Array.from({ length: 20 }, (_, index) => reporter(index + 2, 'fixed')),
    reporter(22, 'dismissed'),
    reporter(23, 'auto_dismissed'),
  ]);
  await desk.app`update dependabot_alerts set missing=true where source=${source} and number=23`;
  await desk.app`update provider_feeds set last_received=22, last_inserted=0 where source=${source}`;
  await findIntegrations(page, desk.origin, 'Dependabot');
  const coverage = page.getByRole('region', { name: 'Feed coverage' });
  await expect(coverage).toContainText(
    '22 alerts received. 0 new or changed. 23 changes in total.'
  );
  await expect(coverage.getByRole('button', { name: /View events/ })).toHaveCount(0);
  await expect(page.getByRole('region', { name: 'Recent collection changes' })).toContainText(
    '23 alerts received. 23 new or changed.'
  );
  const show = coverage.getByRole('button', { name: 'View alerts for Dependabot Atlas' });
  await show.press('Enter');
  const panel = page.getByRole('region', { name: 'Dependabot alerts Atlas' });
  await expect(panel.getByRole('heading', { level: 2 })).toBeFocused();
  await expect(panel.getByText(/do not verify a commit/)).toBeVisible();
  const filters = panel.getByRole('group', { name: 'GitHub alert state' });
  const rows = panel.getByRole('listitem');
  await expect(filters.getByRole('button', { name: 'Open 1' })).toHaveAttribute(
    'aria-pressed',
    'true'
  );
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText('sample-1');
  await expect(rows.first()).toContainText('Medium');
  await expect(rows.first()).toContainText('apps/portal/package.json');
  await expect(panel.getByText(/1 alert was missing/)).toBeVisible();
  for (const [name, count] of [
    ['Fixed 20', 20],
    ['Dismissed 1', 1],
    ['Auto-dismissed 1', 1],
  ] as const) {
    const control = filters.getByRole('button', { name, exact: true });
    await control.press('Space');
    await expect(control).toHaveAttribute('aria-pressed', 'true');
    await expect(rows).toHaveCount(count);
    await expect(rows.first()).toContainText('No linked finding');
    await expect(panel.getByRole('link')).toHaveCount(0);
  }
  await expect(rows.first()).toContainText('Missing from latest import. Last seen');
  const all = filters.getByRole('button', { name: 'All states 23' });
  await all.press('Enter');
  await expect(rows).toHaveCount(20);
  await expect(rows.first()).toContainText('sample-23');
  const previous = panel.getByRole('button', { name: 'Previous page' });
  const next = panel.getByRole('button', { name: 'Next page' });
  await expect(previous).toBeDisabled();
  await next.press('Enter');
  await expect(rows).toHaveCount(3);
  await expect(rows.first()).toContainText('sample-3');
  await expect(panel.getByText(/Page 2/)).toBeFocused();
  await expect(next).toBeDisabled();
  await page.reload();
  await expect(page).toHaveURL(desk.origin + '/providers');
  await expect(all).toHaveAttribute('aria-pressed', 'true');
  await expect(rows).toHaveCount(3);
  const link = panel.getByRole('link', { name: /Open finding.*#1/ });
  await link.press('Enter');
  await expect(page.getByRole('heading', { level: 1 })).toContainText('Dependabot #1');
  await expect(page.getByRole('heading', { level: 1 })).toContainText('sample/atlas');
  await page.goBack();
  await expect(panel.getByText(/Page 2/)).toBeVisible();
  await link.click();
  await page.getByRole('link', { name: 'Back to alerts' }).click();
  await expect(page).toHaveURL(desk.origin + '/providers');
  await expect(all).toHaveAttribute('aria-pressed', 'true');
  await expect(rows).toHaveCount(3);
  await previous.press('Enter');
  await expect(panel.getByText(/Page 1/)).toBeFocused();
  await expect(rows).toHaveCount(20);
  await panel.getByRole('button', { name: 'Back to feeds' }).press('Enter');
  await expect(show).toBeFocused();
  await expect(panel).toHaveCount(0);
  await show.click();
  await expect(rows).toHaveCount(1);
  await coverage.getByRole('button', { name: /Hide alerts/ }).click();
  await expect(panel).toHaveCount(0);
});

test('member distinguishes pending, empty and closed-only feeds and can change scope during a read', async ({
  page,
  desk,
}) => {
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  const awaiting = await feed(desk.app, 'Awaiting');
  await feed(desk.app, 'Empty', []);
  const archive = await feed(desk.app, 'Archive', [reporter(8, 'fixed')]);
  await feed(desk.app, 'Atlas', [reporter(10, 'open')]);
  await desk.app`update provider_feeds set last_error='unreachable' where source=${archive}`;
  const failure = desk.app.json({
    provider: 'dependabot',
    received: 0,
    inserted: 0,
    error: 'unreachable',
    revision_changed: false,
  });
  await desk.app`insert into audit_log (at,actor_kind,capability,target_kind,target_id,outcome,args)
    values (now(),'system','providers.collect','provider_feed',${archive},'error',${failure})`;
  await findIntegrations(page, desk.origin, 'dependency alerts');
  const historyFailure = page
    .getByRole('region', { name: 'Recent collection changes' })
    .getByRole('listitem')
    .filter({ hasText: 'Check the local sync' });
  await expect(historyFailure).toContainText('Dependabot Archive');
  await expect(historyFailure).not.toContainText('alerts received');
  const coverage = page.getByRole('region', { name: 'Feed coverage' });
  const show = (label: string) =>
    coverage.getByRole('button', { name: 'View alerts for Dependabot ' + label });
  const panel = page.getByRole('region', { name: /Dependabot alerts/ });
  await show('Awaiting').click();
  await expect(panel.getByText(/Waiting for the first successful import/)).toBeVisible();
  await expect(panel.getByRole('button', { name: 'Open 0' })).toHaveCount(0);
  await desk.app`update provider_feeds set last_error='not_found' where source=${awaiting}`;
  await panel.getByRole('button', { name: 'Refresh alerts' }).click();
  await expect(
    coverage.getByRole('listitem').filter({ hasText: 'Dependabot Awaiting' })
  ).toContainText('Needs attention');
  await expect(panel.getByText(/Waiting for the first successful import/)).toBeVisible();
  await expect(panel.getByRole('button', { name: 'Open 0' })).toHaveCount(0);
  await desk.app`update provider_feeds set last_ok_at=now(), collected_through=now(), last_error=null where source=${awaiting}`;
  await panel.getByRole('button', { name: 'Refresh alerts' }).click();
  await expect(panel.getByText('No alerts saved for this repository.')).toBeVisible();
  await expect(panel.getByRole('button', { name: 'Open 0' })).toBeVisible();
  await show('Empty').click();
  await expect(panel.getByText('No alerts saved for this repository.')).toBeVisible();
  await expect(panel.getByRole('button', { name: 'Open 0' })).toBeVisible();
  const pause = Promise.withResolvers<void>();
  const finished = Promise.withResolvers<void>();
  await page.route(
    endpoint,
    async (route) => {
      await pause.promise;
      await route.continue();
      finished.resolve();
    },
    { times: 1 }
  );
  try {
    await show('Atlas').click();
    await expect(panel.getByText('Loading saved alerts...')).toBeVisible();
    await expect(panel.getByRole('button', { name: 'Refresh alerts' })).toBeDisabled();
    await expect(page.getByRole('button', { name: 'Refreshing...' })).toBeDisabled();
    await expect(panel.getByText('No alerts saved for this repository.')).toHaveCount(0);
    await show('Archive').click();
    await expect(panel.getByText(/No alerts match this state/)).toBeVisible();
    await panel.getByRole('button', { name: 'All states 1' }).click();
    await expect(panel.getByText('sample-8')).toBeVisible();
  } finally {
    pause.resolve();
  }
  await finished.promise;
  await page.waitForLoadState('networkidle');
  await expect(panel.getByText('sample-8')).toBeVisible();
  await expect(panel.getByText('sample-10')).toHaveCount(0);
  await expect(panel.getByText(/Last known import/)).toBeVisible();
  await expect(coverage.getByText(/Check the local sync/)).toBeVisible();
  await desk.app`update provider_feeds set current_scope=false, configured=false where source=${archive}`;
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await expect(panel).toHaveCount(0);
  await expect(page.getByText(/This Dependabot feed is no longer available/)).toBeVisible();
  await expect(show('Archive')).toHaveCount(0);
  await expect(historyFailure).toContainText('Previous scope ' + archive.slice(-16));
  await show('Atlas').click();
  await expect(panel.getByText('sample-10')).toBeVisible();
  await expect(panel.getByRole('button', { name: 'Open 1' })).toHaveAttribute(
    'aria-pressed',
    'true'
  );
  await page.context().clearCookies();
  await panel.getByRole('button', { name: 'Refresh alerts' }).click();
  await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible();
  await expect(page.getByText('sample-10')).toHaveCount(0);
});

test('keeps a dated page only for a transient failure and recovers from denied and invalid reads', async ({
  page,
  desk,
}) => {
  await feed(desk.app, 'Atlas', [reporter(7, 'open'), reporter(8, 'fixed')]);
  await page.goto(desk.origin + '/providers');
  const panel = page.getByRole('region', { name: 'Dependabot alerts Atlas' });
  const refresh = page.getByRole('button', { name: 'Refresh', exact: true });
  const retry = panel.getByRole('button', { name: 'Retry alerts' });
  const fail = () => page.route(endpoint, (route) => route.abort(), { times: 1 });
  await fail();
  await page.getByRole('button', { name: /View alerts/ }).click();
  await expect(panel.getByRole('alert')).toContainText('could not load saved alerts');
  await expect(panel.getByText(/No alerts/)).toHaveCount(0);
  await retry.press('Enter');
  await expect(panel.getByText('sample-7')).toBeVisible();
  await fail();
  await refresh.click();
  await expect(panel.getByRole('alert')).toBeVisible();
  await expect(panel.getByText(/Showing saved results read at/)).toBeVisible();
  await expect(panel.getByText('sample-7')).toBeVisible();
  await page.route(
    endpoint,
    (route) => route.fulfill({ status: 500, json: { error: { code: 'internal' } } }),
    { times: 1 }
  );
  await retry.click();
  await expect(panel.getByRole('alert')).toBeVisible();
  await expect(panel.getByText('sample-7')).toBeVisible();
  await fail();
  await panel.getByRole('button', { name: 'Fixed 1' }).click();
  await expect(panel.getByRole('alert')).toBeVisible();
  await expect(panel.getByText('sample-7')).toHaveCount(0);
  await expect(panel.getByText(/Showing saved results read at/)).toHaveCount(0);
  await retry.click();
  await expect(panel.getByText('sample-8')).toBeVisible();
  await page.route(
    endpoint,
    (route) => route.fulfill({ status: 403, json: { error: { code: 'forbidden' } } }),
    { times: 1 }
  );
  await refresh.click();
  await expect(panel.getByRole('alert')).toContainText('account is not allowed');
  await expect(panel.getByRole('listitem')).toHaveCount(0);
  await page.route(endpoint, (route) => route.fulfill({ json: { result: { items: [] } } }), {
    times: 1,
  });
  await retry.click();
  await expect(panel.getByRole('alert')).toContainText('could not load saved alerts');
  await expect(panel.getByText(/No alerts/)).toHaveCount(0);
  await retry.click();
  await expect(panel.getByText('sample-8')).toBeVisible();
  await expect(panel.getByRole('alert')).toHaveCount(0);
  const feeds = '**/api/v1/capabilities/providers.list';
  await page.route(feeds, (route) => route.abort(), { times: 1 });
  await refresh.click();
  await expect(page.getByText(/Showing the last known feed status/)).toBeVisible();
  await expect(panel.getByText('sample-8')).toBeVisible();
  await page.route(
    feeds,
    (route) => route.fulfill({ status: 403, json: { error: { code: 'forbidden' } } }),
    { times: 1 }
  );
  await refresh.click();
  await expect(
    page.getByRole('region', { name: 'Feed coverage' }).getByRole('alert')
  ).toContainText('account is not allowed');
  await expect(panel).toHaveCount(0);
  await refresh.click();
  await expect(panel.getByText('sample-8')).toBeVisible();
});

test('long package and manifest names, narrow widths and labeled controls', async ({
  page,
  desk,
}, testInfo) => {
  const path = 'packages/' + 'shared'.repeat(80) + '/package.json';
  await feed(desk.app, 'Atlas', [
    {
      ...reporter(1, 'open'),
      package_name: '<b>example</b>' + 'a'.repeat(180),
      manifest_path: path,
    },
  ]);
  await page.goto(desk.origin + '/providers');
  await page.getByRole('button', { name: /View alerts/ }).click();
  const panel = page.getByRole('region', { name: 'Dependabot alerts Atlas' });
  await expect(panel.getByText(path)).toBeVisible();
  await expect(panel.getByRole('listitem')).toContainText('<b>example</b>');
  await expect(panel.locator('b')).toHaveCount(0);
  // The sign-in form below holds the longest unbroken word on this page.
  await expect(page.getByLabel('Client secret', { exact: true })).toBeVisible();
  await page.evaluate(() => document.fonts.ready);
  const widths =
    testInfo.project.name === 'desktop'
      ? [1440, 820, 717, 375, 320]
      : [page.viewportSize()?.width ?? 390];
  for (const width of widths) {
    await page.setViewportSize({ width, height: 900 });
    await expect
      .poll(() => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth))
      .toBe(true);
    if (width <= 640) {
      expect(
        await panel.locator('button,a').evaluateAll((controls) =>
          controls.every((el) => {
            const rect = el.getBoundingClientRect();
            return (
              rect.width >= 44 &&
              rect.height >= 44 &&
              rect.x >= 0 &&
              rect.right <= window.innerWidth
            );
          })
        )
      ).toBe(true);
    }
  }
  if (testInfo.project.name === 'desktop') {
    const audit = await new AxeBuilder({ page })
      .include('#saved-alerts')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
      .analyze();
    expect(audit.violations.map((v) => v.id)).toEqual([]);
    await page.addStyleTag({ content: 'html {font-size:150% !important;}' });
    await expect
      .poll(() => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth))
      .toBe(true);
  }
});

test('an unavailable or changed second page keeps a route back and respects keyboard focus', async ({
  page,
  desk,
}) => {
  const source = await feed(
    desk.app,
    'Atlas',
    Array.from({ length: 21 }, (_, index) => reporter(index + 1, 'fixed'))
  );
  await desk.app`update provider_feeds set last_ok_at=now()-interval '30 minutes',
    collected_through=now()-interval '30 minutes' where source=${source}`;
  await desk.app`insert into provider_feeds(source,provider,label,created_at,next_attempt_at)
    values ('provider-dependabot','dependabot','dependabot',now(),now())`;
  await page.goto(desk.origin + '/providers');
  const feeds = page.getByRole('region', { name: 'Feed coverage' });
  await expect(feeds.getByText('Off', { exact: true })).toBeVisible();
  await expect(feeds.getByText('Stale', { exact: true })).toBeVisible();
  const show = feeds.getByRole('button', { name: /View alerts/ });
  await expect(show).toHaveCount(1);
  await show.click();
  const panel = page.getByRole('region', { name: 'Dependabot alerts Atlas' });
  await expect(panel.getByText(/Last known import/)).toBeVisible();
  await panel.getByRole('button', { name: 'Fixed 21' }).click();
  const next = panel.getByRole('button', { name: 'Next page' });
  const previous = panel.getByRole('button', { name: 'Previous page' });
  const retry = panel.getByRole('button', { name: 'Retry alerts' });
  const rows = panel.getByRole('listitem');
  await expect(rows).toHaveCount(20);
  await page.route(endpoint, (route) => route.abort(), { times: 1 });
  await next.press('Enter');
  await expect(retry).toBeFocused();
  await expect(rows).toHaveCount(0);
  await expect(previous).toBeEnabled();
  await retry.press('Enter');
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText('sample-1');
  await desk.app`update dependabot_alerts set state='dismissed' where source=${source} and number=1`;
  await panel.getByRole('button', { name: 'Refresh alerts' }).click();
  await expect(panel.getByText(/No alerts remain on this page/)).toBeVisible();
  await expect(rows).toHaveCount(0);
  await expect(previous).toBeEnabled();
  const resume = Promise.withResolvers<void>();
  await page.route(
    endpoint,
    async (route) => {
      await resume.promise;
      await route.continue();
    },
    { times: 1 }
  );
  const dismissed = panel.getByRole('button', { name: /^Dismissed/ });
  try {
    await previous.press('Enter');
    await expect(panel.getByText('Loading saved alerts...')).toBeVisible();
    await dismissed.focus();
  } finally {
    resume.resolve();
  }
  await expect(rows).toHaveCount(20);
  await expect(dismissed).toBeFocused();
  await dismissed.press('Enter');
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText('sample-1');
});

test('first imports between feed and alert reads keep counts tied to their own observation time', async ({
  page,
  desk,
}) => {
  const earlier = await feed(desk.app, 'Earlier');
  const later = await feed(desk.app, 'Later');
  await page.goto(desk.origin + '/providers');
  const coverage = page.getByRole('region', { name: 'Feed coverage' });
  const panel = page.getByRole('region', { name: /Dependabot alerts/ });
  const waiting = panel.getByText(/Waiting for the first successful import/);
  const empty = panel.getByText('No alerts saved for this repository.');
  const observation = panel.getByText(/Last known import/).locator('time');

  // Coverage is still waiting when the alert query sees the first complete empty import.
  await expect(coverage.getByText('Waiting', { exact: true })).toHaveCount(2);
  const first = new Date();
  await desk.app`update provider_feeds set last_ok_at=${first}, collected_through=${first} where source=${earlier}`;
  await coverage.getByRole('button', { name: /View alerts for Dependabot Earlier/ }).click();
  await expect(empty).toBeVisible();
  await expect(observation).toHaveAttribute('datetime', first.toISOString());
  await expect(waiting).toHaveCount(0);
  await expect(panel.getByRole('button', { name: 'Open 0' })).toBeVisible();

  // Conversely, a newer feed read must not turn a retained pending page into an empty import.
  await coverage.getByRole('button', { name: /View alerts for Dependabot Later/ }).click();
  await expect(waiting).toBeVisible();
  const second = new Date();
  await desk.app`update provider_feeds set last_ok_at=${second}, collected_through=${second} where source=${later}`;
  await page.route(endpoint, (route) => route.abort(), { times: 1 });
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await expect(coverage.getByText('Current', { exact: true })).toHaveCount(2);
  await expect(panel.getByText(/Showing saved results read at/)).toBeVisible();
  await expect(waiting).toBeVisible();
  await expect(empty).toHaveCount(0);
  await expect(observation).toHaveCount(0);
  await expect(panel.getByRole('button', { name: 'Open 0' })).toHaveCount(0);
  await panel.getByRole('button', { name: 'Retry alerts' }).press('Enter');
  await expect(empty).toBeVisible();
  await expect(observation).toHaveAttribute('datetime', second.toISOString());
  await expect(waiting).toHaveCount(0);
});

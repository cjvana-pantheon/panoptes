import { readFile } from 'node:fs/promises';
import { test, expect } from './desk.js';

const reportApi = '**/api/v1/capabilities/reports.posture';
const layout = () => document.documentElement.scrollWidth <= window.innerWidth + 1;

test('report periods, history, refresh, Markdown and print use the same selected data', async ({
  page,
  desk,
}) => {
  const { app, origin } = desk;
  await page.goto(origin + '/reports');
  const period = page.getByRole('combobox', { name: 'Period' });
  const refresh = page.getByRole('button', { name: 'Refresh' });
  const print = page.getByRole('button', { name: 'Print', exact: true });
  const download = page.getByRole('button', { name: 'Download Markdown' });
  await expect(period).toHaveValue('30');
  await expect(page.getByText('No open findings.', { exact: true })).toBeVisible();
  await expect(page.getByText('No fixes recorded in this period.')).toBeVisible();
  await expect(page.getByText('No risks accepted in this period.')).toBeVisible();
  await expect(page.getByText('No finding changes in this period.')).toBeVisible();
  await expect(
    page.getByText('No recognized application events in the past 24 hours.')
  ).toBeVisible();
  await expect(page.getByText('No active inventory.', { exact: true }).first()).toBeVisible();
  await expect(page.getByText('No check here').first()).toBeVisible();
  expect(await page.evaluate(layout)).toBe(true);

  await app`insert into assets(kind,key,name) values('repo','sample','Sample')`;
  await app`insert into findings(title,asset_id,fingerprint,rule_id,status,severity,source,first_seen_at,
    resolved_at,suppressed_reason)
    select name,id,name,'review',status,'critical','scanner',now()-interval '10 days',
      case when status='open' then null else now()-interval '1 day' end,
      case when status='accepted_risk' then 'Dated | <decision>' end
    from (values ('Review item','open'),('Approval item','accepted_risk'),('Completed','fixed'))
      f(name,status) cross join (select id from assets) a`;
  await refresh.click();
  const top = page
    .getByRole('table', { name: 'Highest open risks' })
    .getByRole('link', { name: 'Review item' });
  const overdue = page
    .getByRole('table', { name: 'Most overdue findings' })
    .getByRole('link', { name: 'Review item' });
  const accepted = page
    .getByRole('table', { name: 'Accepted risks' })
    .getByRole('link', { name: 'Approval item' });
  await expect(top).toBeVisible();
  await expect(page.getByText('Dated | <decision>')).toBeVisible();
  await expect(page.getByRole('table', { name: 'Time to fix' })).toContainText('9.0');
  const opened = page
    .getByRole('table', { name: 'Finding changes' })
    .getByRole('row', { name: /Opened/ });
  for (const days of ['7', '30', '90', '180', '365']) {
    await period.selectOption(days);
    await expect(
      page.getByText('Last ' + days + ' days compared with the preceding ' + days + ' days.')
    ).toBeVisible();
    await expect(opened.getByRole('cell').first()).toHaveText(days === '7' ? '0' : '3');
    expect(await page.evaluate(layout)).toBe(true);
  }
  await period.focus();
  await page.keyboard.press('Tab');
  await expect(refresh).toBeFocused();
  const refreshed = page.waitForResponse(reportApi);
  await page.keyboard.press('Enter');
  await (await refreshed).finished();
  await period.selectOption('180');
  await expect(period).toHaveValue('180');
  await expect(download).toBeEnabled();
  await page.reload();
  await expect(period).toHaveValue('180');
  for (const link of [top, overdue, accepted]) {
    if (link === top) {
      await link.focus();
      await link.press('Enter');
    } else await link.click();
    await expect(page).toHaveURL(/\/findings\/[0-9a-f-]{36}$/);
    await page.goBack();
    await expect(period).toHaveValue('180');
    await expect(download).toBeEnabled();
  }

  const result = page.waitForEvent('download');
  await download.click();
  const saved = await result;
  expect(saved.suggestedFilename()).toMatch(/^operations-\d{4}-\d{2}-\d{2}-180d\.md$/);
  const md = await readFile(await saved.path(), 'utf8');
  expect(md).toContain('180 days from');
  expect(md).toContain('Dated &#124; &#60;decision&#62;');
  expect(md).toContain('Review item');
  expect(md).toContain('## Weekly changes');
  expect(md).toContain('## Control evidence');

  for (const headingName of [
    'KEV & SLA',
    'Attack paths',
    'CIEM & DSPM',
    'Hosted & desktop drift',
    'Framework readiness',
    'Live telemetry',
  ]) {
    await expect(page.getByRole('heading', { level: 2, name: headingName })).toBeVisible();
  }
  const downloadJsonBtn = page.getByRole('button', { name: 'Download JSON' });
  await expect(downloadJsonBtn).toBeEnabled();
  const jsonDownloadPromise = page.waitForEvent('download');
  await downloadJsonBtn.click();
  const jsonSaved = await jsonDownloadPromise;
  expect(jsonSaved.suggestedFilename()).toMatch(/^panoptes-posture-\d{4}-\d{2}-\d{2}\.json$/);
  const parsedJson = JSON.parse(await readFile(await jsonSaved.path(), 'utf8')) as Record<
    string,
    unknown
  >;
  expect(parsedJson).not.toHaveProperty('markdown');
  expect(parsedJson.live_telemetry_health).toMatchObject({ expected_views: 25 });
  expect(parsedJson.kev_exposure).toMatchObject({ open_critical: 1 });

  await page.evaluate(() =>
    window.addEventListener(
      'beforeprint',
      () => {
        document.documentElement.dataset.printed = 'ready';
      },
      { once: true }
    )
  );
  await print.click();
  await expect(page.locator('html')).toHaveAttribute('data-printed', 'ready');
  await page.emulateMedia({ media: 'print', colorScheme: 'dark' });
  await expect(download).toBeHidden();
  await expect(page.getByRole('heading', { name: 'Control evidence' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Activity retention' })).toBeVisible();
  await expect(page.locator('.desk-shell > aside')).toBeHidden();
  const pdf = await page.pdf({
    format: 'A4',
    printBackground: true,
    path: test.info().outputPath('report.pdf'),
  });
  expect(pdf.subarray(0, 5).toString()).toBe('%PDF-');
  expect(pdf.length).toBeGreaterThan(10000);
});

test('loading, denied, failed, retry and export failure states keep stale material out of exports', async ({
  page,
  desk,
}) => {
  let release = () => {};
  const requestHeld = new Promise<void>((resolve) => {
    release = resolve;
  });
  await page.route(reportApi, async (route) => {
    await requestHeld;
    await route.fulfill({ status: 403, json: { error: { code: 'forbidden' } } });
  });
  await page.goto(desk.origin + '/reports', { waitUntil: 'domcontentloaded' });
  const download = page.getByRole('button', { name: 'Download Markdown' });
  const print = page.getByRole('button', { name: 'Print', exact: true });
  const retry = page.getByRole('button', { name: 'Retry' });
  await expect(page.getByText('Loading report...')).toBeVisible();
  await expect(download).toBeDisabled();
  await expect(print).toBeDisabled();
  release();
  await expect(page.getByRole('alert')).toContainText('not allowed');
  await expect(download).toBeDisabled();
  await page.unroute(reportApi);
  await page.route(
    reportApi,
    (route) => route.fulfill({ status: 200, json: { result: { days: 30 } } }),
    { times: 1 }
  );
  await retry.click();
  await expect(page.getByRole('alert')).toContainText('The request failed');
  await expect(print).toBeDisabled();
  await retry.click();
  await expect(download).toBeEnabled();
  await page.evaluate(() => {
    const original = URL.createObjectURL.bind(URL);
    URL.createObjectURL = () => {
      URL.createObjectURL = original;
      throw new Error('Export unavailable');
    };
  });
  await download.click();
  await expect(page.getByRole('alert')).toContainText('could not export');
  const saved = page.waitForEvent('download');
  await download.click();
  expect((await saved).suggestedFilename()).toContain('30d.md');
  await expect(page.getByRole('alert')).toHaveCount(0);

  await page.route(reportApi, (route) => route.abort(), { times: 1 });
  await page.getByRole('button', { name: 'Refresh' }).click();
  await expect(page.getByRole('alert')).toContainText('The request failed');
  await expect(download).toBeDisabled();
  await expect(page.getByRole('table', { name: 'Finding changes' })).toHaveCount(0);
  await retry.click();
  await expect(download).toBeEnabled();
  expect(await page.evaluate(layout)).toBe(true);
});

test('a slow prior period cannot replace a more recent selection', async ({ page, desk }) => {
  await page.goto(desk.origin + '/reports');
  const period = page.getByRole('combobox', { name: 'Period' });
  const download = page.getByRole('button', { name: 'Download Markdown' });
  await expect(download).toBeEnabled();
  let release = () => {};
  const prior = new Promise<void>((resolve) => {
    release = resolve;
  });
  await page.route(reportApi, async (route) => {
    if (route.request().postData()?.includes('"days":7')) await prior;
    await route.continue();
  });
  const first = page.waitForRequest(reportApi);
  await period.selectOption('7');
  await first;
  await expect(download).toBeDisabled();
  await period.selectOption('90');
  await expect(page.getByText('Last 90 days compared with the preceding 90 days.')).toBeVisible();
  const late = page.waitForResponse(reportApi);
  release();
  await (await late).finished();
  await expect(period).toHaveValue('90');
  await expect(download).toBeEnabled();
  const saved = page.waitForEvent('download');
  await download.click();
  expect((await saved).suggestedFilename()).toContain('90d.md');
});

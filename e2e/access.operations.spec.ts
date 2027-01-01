import { expect, test } from './desk.js';
import { type Page } from '@playwright/test';

function operations(page: Page) {
  const button = (name: string) => page.getByRole('button', { name, exact: true });
  const dialog = page.getByRole('dialog');
  const submit = dialog.getByRole('button', { name: 'Create token' });
  const field = (name: string) =>
    name === 'Workspace'
      ? dialog.getByLabel(name, { exact: true })
      : page.getByLabel(name, { exact: true });
  const open = async () => {
    await page.getByRole('main').getByRole('button', { name: 'Create token' }).click();
    await expect(dialog).toBeVisible();
  };
  const fill = async (purpose: 'report' | 'release', name: string) => {
    await field('Name').fill(name);
    await field('Purpose').selectOption(purpose);
    await field('Repository').fill('demo/shop');
    await field('Workspace').fill('apps/site');
    await field('Branch').fill('main');
  };
  return { button, dialog, submit, field, open, fill };
}
const fits = async (page: Page) =>
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
  ).toBeLessThanOrEqual(1);
test('keep the keyboard on a control after a revoke, also when the next frame comes early', async ({
  desk,
  page,
}) => {
  const { button } = operations(page);
  await desk.app`insert into api_tokens(owner_account_id,name,token_hash,prefix,scopes,expires_at)
    values(${desk.accountId},'Nightly job',${'a'.repeat(64)},'pat_synthetic',array['read'],now()+interval '1 day')`;
  await page.goto(desk.origin + '/tokens');
  await button('Revoke Nightly job').press('Enter');
  // A busy browser can draw a frame before React closes the dialog. Run frame callbacks at once.
  await page.evaluate(() => {
    window.requestAnimationFrame = (run) => {
      run(performance.now());
      return 0;
    };
  });
  await button('Revoke token').press('Enter');
  await expect(button('Revoke Nightly job')).toHaveCount(0);
  await expect(page.getByRole('main').getByRole('button', { name: 'Create token' })).toBeFocused();
});
test('create two independent job grants, recover from failure and revoke a credential', async ({
  desk,
  page,
  context,
}) => {
  const { button, dialog, submit, field, open, fill } = operations(page);
  await page.goto(desk.origin + '/tokens');
  await expect(page.getByText(/No API tokens yet/)).toBeVisible();
  await open();
  await expect(submit).toBeDisabled();
  await fill('report', 'Web imports');
  await field('Workspace').fill('../site');
  await expect(submit).toBeDisabled();
  await expect(dialog.getByRole('alert')).toBeVisible();
  await field('Workspace').fill('apps/site');
  await field('Branch').fill('*');
  await expect(submit).toBeDisabled();
  await field('Branch').fill('main');
  const duration = field('Expires after (days)');
  for (const value of ['0', '366', '1.3', '']) {
    await duration.fill(value);
    await expect(submit).toBeDisabled();
  }
  await duration.fill('2');
  await fits(page);
  await page.route(
    '**/capabilities/tokens.create',
    (r) => r.fulfill({ status: 503, json: { error: { code: 'internal' } } }),
    { times: 1 }
  );
  await submit.click();
  await expect(dialog.getByRole('alert')).toBeVisible();
  await submit.click();
  await expect(button('Copy token')).toBeVisible();
  await expect(page.getByTestId('token-value')).toHaveText('panoptes_...****');
  await expect(page.getByTestId('token-value')).toHaveAttribute('aria-live', 'off');
  await expect(button('Show token')).toHaveAttribute('aria-pressed', 'false');
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: desk.origin });
  await button('Copy token').click();
  await expect(page.getByText('Token copied to clipboard')).toBeVisible();
  await button('Show token').click();
  await expect(button('Hide token')).toHaveAttribute('aria-pressed', 'true');
  expect(
    await page.evaluate(async () => {
      const stored = await navigator.clipboard.readText();
      await navigator.clipboard.writeText('');
      return (
        stored.length > 0 &&
        stored !== 'panoptes_...****' &&
        stored === document.querySelector('[data-testid="token-value"]')?.textContent
      );
    })
  ).toBe(true);
  await button('Hide token').click();
  await expect(page.getByTestId('token-value')).toHaveText('panoptes_...****');
  await button('Done').click();
  await expect(page.getByTestId('token-value')).toHaveCount(0);
  await expect(page.getByRole('cell', { name: /Import reports/ })).toContainText(
    'demo/shop / apps/site'
  );
  await open();
  await fill('release', 'Release decisions');
  await submit.click();
  await button('Done').click();
  await expect(page.getByRole('cell', { name: /Check releases/ })).toContainText('apps/site');
  await page.reload();
  await button('Refresh').click();
  await button('Revoke Web imports').click();
  await button('Cancel').click();
  await expect(dialog).toHaveCount(0);
  await button('Revoke Web imports').click();
  await page.route(
    '**/capabilities/tokens.revoke',
    (r) => r.fulfill({ status: 503, json: { error: { code: 'internal' } } }),
    { times: 1 }
  );
  await button('Revoke token').click();
  await expect(dialog.getByRole('alert')).toBeVisible();
  await button('Revoke token').click();
  await expect(page.getByRole('row', { name: /Web imports/ })).toContainText('Revoked');
  await page.reload();
  await expect(page.getByRole('row', { name: /Web imports/ })).toContainText('Revoked');
  await expect(page.getByRole('row', { name: /Release decisions/ })).toContainText('Active');
  await fits(page);
});

test('custom service permissions, keyboard cancellation, unavailable clipboard and pagination', async ({
  page,
  desk,
}) => {
  const { button, dialog, submit, field, open } = operations(page);
  await page.addInitScript(() =>
    Object.defineProperty(navigator, 'clipboard', { value: undefined, configurable: true })
  );
  await page.goto(desk.origin + '/tokens');
  await open();
  await button('Cancel').click();
  await open();
  await page.keyboard.press('Escape');
  await expect(dialog).toHaveCount(0);
  await open();
  await field('Name').fill('Local automation');
  await field('Purpose').selectOption('custom');
  await field('Read').uncheck();
  await expect(submit).toBeDisabled();
  await field('Triage').check();
  await field('Run').check();
  await field('Read').check();
  await expect(dialog.getByRole('checkbox')).toHaveCount(3);
  await submit.click();
  await button('Copy token').click();
  await expect(page.getByText(/Copying failed/)).toBeVisible();
  await button('Done').click();
  await expect(page.getByRole('row', { name: /Local automation/ })).toContainText(
    /Triage, Run, Read/
  );
  await desk.app`insert into api_tokens(name,owner_account_id,token_hash,prefix,scopes,expires_at)
    select 'Past '||n,${desk.accountId},gen_random_uuid()::text,'obsolete',array['read'],now()-interval '1 day' from generate_series(1,26) n`;
  await button('Refresh').click();
  await expect(page.getByRole('cell', { name: 'Expired' }).first()).toBeVisible();
  await button('Next page').click();
  await expect(page.getByRole('row', { name: /Local automation/ })).toBeVisible();
  await button('Previous page').click();
  await expect(button('Previous page')).toBeDisabled();
});

test('audit filters include denied calls, recover from missing labels, browse pages and keep scopes private', async ({
  page,
  desk,
}) => {
  const { button, field } = operations(page);
  await desk.app`insert into audit_log(actor_kind,actor_id,capability,outcome,error_code,args)
   select 'account',${desk.accountId},'tokens.create','denied','forbidden','{}' from generate_series(1,31)`;
  await page.route(
    '**/api/v1/capabilities',
    (r) => r.fulfill({ status: 503, json: { error: { code: 'internal' } } }),
    { times: 1 }
  );
  await page.goto(desk.origin + '/audit');
  await expect(page.getByText(/list of operations is unavailable/)).toBeVisible();
  await button('Refresh').click();
  await field('Capability').selectOption('tokens.create');
  await field('Actor').selectOption('me');
  await field('Outcome').selectOption('denied');
  await expect(button('Next page')).toBeEnabled();
  const rows = page.getByRole('row').filter({ hasText: 'tokens.create' });
  await expect(rows).toHaveCount(25);
  await expect(rows.first()).toContainText('You');
  await button('Next page').click();
  await expect(rows).toHaveCount(6);
  await button('Previous page').click();
  await expect(rows).toHaveCount(25);
  await field('Outcome').selectOption('ok');
  await expect(page.getByText('No audit entries match these filters.')).toBeVisible();
  await field('Capability').selectOption('');
  await field('Actor').selectOption('anyone');
  await field('Outcome').selectOption('');
  await expect(button('Next page')).toBeEnabled();
  await button('Next page').click();
  await expect(page.getByRole('cell', { name: 'auth.signin', exact: true })).toBeVisible();
  await fits(page);
});

test('connect application logs to one service, review the stream and revoke the grant', async ({
  page,
  desk,
  context,
  request,
}) => {
  const { button, dialog, submit, field, open } = operations(page);
  await page.goto(desk.origin + '/providers');
  const panel = page.getByRole('region', { name: 'OpenTelemetry logs' });
  await expect(panel).toContainText('No recent OpenTelemetry activity.');
  const help = panel.getByText('Connect a collector');
  await help.press('Enter');
  await expect(panel.getByText(/Send OTLP/)).toContainText(desk.origin + '/v1/logs');
  await fits(page);
  await help.click();
  await panel.getByRole('link', { name: 'Manage API tokens' }).click();
  await open();
  await field('Name').fill('Checkout events');
  const choice = field('Purpose');
  await choice.selectOption('collector');
  const service = field('Service name');
  await expect(submit).toBeDisabled();
  await service.fill('Shop/Cart');
  await expect(dialog.getByRole('alert')).toContainText('lowercase');
  await expect(submit).toBeDisabled();
  await service.fill('web.checkout');
  await choice.selectOption('report');
  await expect(service).toHaveCount(0);
  await expect(submit).toBeDisabled();
  await choice.selectOption('collector');
  await expect(service).toHaveValue('web.checkout');
  await submit.click();
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: desk.origin });
  await button('Copy token').click();
  await expect(page.getByText('Token copied to clipboard')).toBeVisible();
  const secret = await page.evaluate(async () => {
    const copied = await navigator.clipboard.readText();
    await navigator.clipboard.writeText('');
    return copied;
  });
  await button('Done').click();
  await page.reload();
  const row = page.getByRole('row', { name: /Checkout events/ });
  await expect(row).toContainText('OpenTelemetry logs');
  await expect(row).toContainText('web.checkout');
  await expect(page.getByTestId('token-value')).toHaveCount(0);
  const send = () =>
    request.post(desk.origin + '/v1/logs', {
      headers: { authorization: 'Bearer ' + secret },
      data: {
        resourceLogs: [
          {
            resource: {
              attributes: [{ key: 'service.name', value: { stringValue: 'web.checkout' } }],
            },
            scopeLogs: [
              {
                logRecords: [
                  {
                    eventName: 'read',
                    timeUnixNano: String(BigInt(Date.now()) * 1_000_000n),
                    attributes: [
                      { key: 'activity.actor.kind', value: { stringValue: 'user' } },
                      { key: 'activity.outcome', value: { stringValue: 'success' } },
                      { key: 'log.record.uid', value: { stringValue: 'local-checkout' } },
                    ],
                  },
                ],
              },
            ],
          },
        ],
      },
    });
  // API requests made by a separate exporter never carry the browser's session.
  await row.getByRole('button', { name: 'View events for web.checkout' }).click();
  const source = page
    .getByRole('region', { name: 'Search events' })
    .getByLabel('Source', { exact: true });
  await expect(source).toHaveValue('otlp.web.checkout');
  await page.goto(desk.origin + '/providers');
  await expect(panel).toContainText('No recent OpenTelemetry activity.');
  expect((await send()).status()).toBe(200);
  expect((await send()).status()).toBe(200);
  await page.route('**/capabilities/sources.list', (r) => r.abort(), { times: 1 });
  await button('Refresh').click();
  await expect(panel).toContainText('Activity is unavailable.');
  await button('Refresh').click();
  await expect(panel).toContainText('1 event · Recent');
  await fits(page);
  await panel.getByRole('button', { name: 'View events for web.checkout' }).click();
  await expect(source).toHaveValue('otlp.web.checkout');
  await expect(page.getByRole('cell', { name: 'read', exact: true })).toBeVisible();
  await expect(page).toHaveURL(desk.origin + '/events');
  await page.reload();
  await expect(source).toHaveValue('otlp.web.checkout');
  await page.goBack();
  await panel.getByRole('link', { name: 'Manage API tokens' }).click();
  await button('Revoke Checkout events').click();
  await button('Revoke token').click();
  await expect(row).toContainText('Revoked');
  expect((await send()).status()).toBe(401);
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.goto(desk.origin + '/providers');
  await expect(panel).toContainText('1 event · Recent');
  await expect(panel.getByRole('link', { name: 'Manage API tokens' })).toHaveCount(0);
});

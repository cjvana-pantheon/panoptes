import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:net';
import path from 'node:path';
import type { Page } from '@playwright/test';
import type { Sql } from '@panoptes/db';
import { startServer } from '../apps/api/src/server.js';
import { forward } from './access-forward.js';
import { expect, test } from './desk.js';
import { pairFixture } from './investigator-fixture.js';

const shared = 'https://desk.example.test';
const operator = 'operator@example.test';
const unavailable = 'The private connection is unavailable on this desk.';
const fits = () => document.documentElement.scrollWidth <= window.innerWidth + 1;

async function availablePort(): Promise<number> {
  const socket = createServer().listen(0, '127.0.0.1');
  await once(socket, 'listening');
  const bound = socket.address();
  socket.close();
  await once(socket, 'close');
  if (!bound || typeof bound === 'string') throw new Error('No test port available.');
  return bound.port === 58081 ? availablePort() : bound.port;
}

async function guidance(
  page: Page,
  db: Sql,
  accountId: string,
  browser: string,
  client: string | null,
  admin: boolean
) {
  const access = browser === shared;
  const site = page.locator('meta[name="panoptes-auth"]');
  if (page.viewportSize()?.width === 390) await page.setViewportSize({ width: 320, height: 640 });
  await page.goto(browser + '/investigations');
  if (access) {
    await expect(site).toHaveAttribute('content', 'cloudflare-access');
    expect(await site.getAttribute('data-client-port')).toBe(client ? new URL(client).port : null);
  } else await expect(site).toHaveCount(0);

  const usage = page.getByRole('region', { name: 'My draft usage' });
  const connection =
    'PANOPTES_INVESTIGATOR_ORIGIN=' +
    client +
    (access ? ' PANOPTES_INVESTIGATOR_BROWSER_ORIGIN=' + browser : '') +
    ' pnpm investigator ';
  for (const paired of [false, true]) {
    if (paired) {
      // A paused test connection allows checking --watch without starting any work.
      await pairFixture(db, accountId, new Date(), { enabled: false });
      await page.reload();
    }
    const details = usage.getByText(
      paired ? 'Reconnect or move to another computer' : 'Connect this computer',
      { exact: true }
    );
    await details.press('Enter');
    if (client) {
      await expect(
        usage.getByText(connection + '--connect --provider openrouter', { exact: true })
      ).toBeVisible();
      if (paired)
        await expect(
          usage.getByText(connection + '--watch --provider openrouter', { exact: true })
        ).toBeVisible();
      else await expect(usage).not.toContainText('--watch');
      if (access) await expect(usage).toContainText('on port ' + new URL(client).port);
      else await expect(usage).not.toContainText('PANOPTES_INVESTIGATOR_BROWSER_ORIGIN');
    } else {
      await expect(usage.getByText(unavailable, { exact: false })).toBeVisible();
      await expect(usage).not.toContainText('pnpm investigator');
    }
    await expect.poll(() => page.evaluate(fits)).toBe(true);
    await details.click();
    await expect(usage.locator('details')).not.toHaveAttribute('open');
  }
  if (!client) {
    await page.goto(browser + '/investigations#connect=' + 'a'.repeat(64) + '.Abcd1234.54321');
    await page.reload();
    await expect(usage.getByText(unavailable, { exact: false })).toBeVisible();
    await expect(usage.getByLabel('Confirmation label from this computer')).toHaveCount(0);
    await expect(usage.getByRole('button', { name: 'Confirm pairing' })).toHaveCount(0);
    await usage.getByRole('button', { name: 'Cancel pairing' }).click();
    await expect(usage.getByText('Reconnect or move to another computer')).toBeVisible();
    await expect(usage.getByRole('button', { name: 'Disconnect' })).toBeEnabled();
  }

  await page.route(
    '**/api/v1/capabilities/sources.list',
    (route) => route.fulfill({ status: 503, json: { error: { code: 'internal' } } }),
    { times: 1 }
  );
  await page.goto(browser + '/providers');
  const logs = page.getByRole('region', { name: 'OpenTelemetry logs' });
  await expect(logs).toContainText('Activity is unavailable.');
  await expect(logs.getByRole('link', { name: 'Manage API tokens' })).toHaveCount(admin ? 1 : 0);
  const help = logs.getByText('Connect a collector', { exact: true });
  await help.press('Enter');
  const instruction = logs.getByText(client ? client + '/v1/logs' : unavailable, {
    exact: !!client,
  });
  await expect(instruction).toBeVisible();
  if (access) await expect(logs).not.toContainText(browser + '/v1/logs');
  if (access && client)
    await expect(logs).toContainText('Use port ' + new URL(client).port + ' on both ends');
  if (!client) await expect(logs).not.toContainText(/\/v1\/logs|Bearer authorization/);
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await expect(logs).toContainText('No recent OpenTelemetry activity.');
  await expect(instruction).toBeVisible();
  await expect.poll(() => page.evaluate(fits)).toBe(true);
  await help.click();
  await expect(instruction).not.toBeVisible();
}

test('standalone pairing and collector use the local desk origin', async ({ page, desk }) => {
  await guidance(page, desk.app, desk.accountId, desk.origin, desk.origin, true);
});

for (const enabled of [true, false]) {
  test(
    'shared pairing and collector ' +
      (enabled ? 'use the actual private port' : 'require a listener'),
    async ({ page, runJourney }) => {
      await runJourney(async (db) => {
        const id = randomUUID();
        const role = enabled ? 'member' : 'admin';
        await db`insert into accounts(id,email,display_name,role) values (${id},${operator},'Operator',${role})`;
        const issuedAt = new Date();
        const clientPort = enabled ? await availablePort() : null;
        const server = await startServer({
          db,
          port: 0,
          hostname: '127.0.0.1',
          publicUrl: shared,
          siteDir: path.resolve('apps/site/dist'),
          ...(clientPort && { clientPort }),
          log: () => {},
          cloudflare: {
            verify(assertion) {
              return Promise.resolve(
                assertion === 'operator'
                  ? {
                      subject: 'operator',
                      email: operator,
                      issuedAt,
                      expiresAt: new Date(issuedAt.getTime() + 3_600_000),
                    }
                  : null
              );
            },
          },
        });
        try {
          const client = clientPort ? 'http://127.0.0.1:' + clientPort : null;
          if (client) {
            const health = await fetch(client + '/healthz', {
              headers: { connection: 'close' },
              signal: AbortSignal.timeout(5000),
            });
            expect(health.ok).toBe(true);
            await health.body?.cancel();
          }
          await page
            .context()
            .route('**/*', (route) =>
              new URL(route.request().url()).origin === shared
                ? forward(route, server.port, 'operator')
                : route.abort()
            );
          await guidance(page, db, id, shared, client, role === 'admin');
        } finally {
          await server.stop(1000);
        }
      });
    }
  );
}

// An AI gateway whose key only the worker has, set up on the models screen: attest it without
// typing a key, let the worker read the model list, choose a model, and refuse a save from a page
// that still shows the gateway calls went to before.
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import AxeBuilder from '@axe-core/playwright';
import { modelsCycleWith } from '../apps/worker/src/models.js';
import { expect, test } from './desk.js';

const BASE_URL = 'PANOPTES_LITELLM_BASE_URL';
const KEY = 'sk-worker-only-key-12345';
const before = process.env[BASE_URL];
let dir: string;
let gateway: Server;
let address: string;

test.beforeAll(async () => {
  dir = mkdtempSync(path.join(tmpdir(), 'panoptes-e2e-gateway-'));
  gateway = createServer((request, response) => {
    const allowed = request.headers.authorization === `Bearer ${KEY}`;
    response.writeHead(allowed ? 200 : 401, { 'content-type': 'application/json' });
    response.end(
      JSON.stringify(
        request.url === '/model/info'
          ? {
              data: [
                { model_name: 'Review-Standard', model_info: { mode: 'chat' } },
                { model_name: 'review-long-context-with-a-long-name', model_info: {} },
                { model_name: 'anthropic/*', model_info: { mode: 'chat' } },
              ],
            }
          : { info: { spend: 1, max_budget: null } }
      )
    );
  });
  await new Promise<void>((resolve) => gateway.listen(0, '127.0.0.1', resolve));
  address = `http://127.0.0.1:${(gateway.address() as AddressInfo).port}`;
});
test.beforeEach(() => {
  process.env[BASE_URL] = address;
});
test.afterAll(() => {
  if (before === undefined) delete process.env[BASE_URL];
  else process.env[BASE_URL] = before;
  gateway.closeAllConnections();
  gateway.close();
  rmSync(dir, { recursive: true, force: true });
});

test('A gateway can be attested and given a model while only the worker has its key', async ({
  page,
  desk,
}) => {
  const keyFile = path.join(dir, `gateway-${test.info().project.name}.key`);
  writeFileSync(keyFile, KEY + '\n', { mode: 0o400 });
  const saves: unknown[] = [];
  page.on('request', (request) => {
    if (request.url().endsWith('/models.provider_key_set')) saves.push(request.postDataJSON());
  });
  const panel = page.getByRole('region', { name: /Multi-LLM provider selector/ });
  const press = (name: string) => panel.getByRole('button', { name, exact: true }).click();
  const open = async () => {
    await page.goto(desk.origin + '/models');
    await panel.getByRole('button', { name: /^LiteLLM/ }).click();
  };

  await open();
  await expect(panel.getByText(`attests zero data retention for ${address}`)).toBeVisible();
  await panel.getByRole('checkbox').check();
  await press('Save gateway');
  await expect(panel.getByText('Gateway settings saved.')).toBeVisible();
  expect(saves).toEqual([
    { provider: 'litellm', expected_endpoint_url: address, zdr_enforced: true },
  ]);
  await expect(panel.getByText('Calls are blocked')).toHaveCount(0);

  await press('Discover models');
  await expect(panel.getByText('Only the worker has the gateway key')).toBeVisible();
  await modelsCycleWith(desk.app, new Date(), {
    [BASE_URL]: address,
    PANOPTES_LITELLM_KEY_FILE: keyFile,
  });
  await press('Discover models');
  const listed = panel.getByLabel('Models on the gateway');
  await expect(listed.locator('option')).toHaveCount(3);
  await expect(panel.getByText('2 models found. 1 name left out')).toBeVisible();
  await listed.selectOption('litellm/Review-Standard');
  await press('Save gateway');
  await expect.poll(() => saves.at(-1)).toMatchObject({ default_model: 'litellm/Review-Standard' });
  await expect(panel.getByText('Gateway settings saved.')).toBeVisible();

  const { violations } = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(violations.map(({ id, nodes }) => ({ id, html: nodes[0]?.html }))).toEqual([]);
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
  ).toBeLessThanOrEqual(1);

  // The server moves to another gateway while this page still shows the first one.
  process.env[BASE_URL] = 'http://localhost:9';
  await panel.getByLabel('Wire protocol').selectOption('anthropic');
  await press('Save gateway');
  await expect(panel.getByText('This changed while you were working.')).toBeVisible();
  await open();
  await expect(
    panel.getByText(`saved for ${address}, and calls now go to http://localhost:9`)
  ).toBeVisible();
  await expect(panel.getByRole('checkbox')).not.toBeChecked();
});

test('The page names the server setting that keeps a gateway address from being used', async ({
  page,
  desk,
}) => {
  process.env[BASE_URL] = 'https://gateway.example.com';
  await page.goto(desk.origin + '/models');
  const panel = page.getByRole('region', { name: /Multi-LLM provider selector/ });
  await panel.getByRole('button', { name: /^LiteLLM/ }).click();
  await expect(
    panel.getByText('PANOPTES_LITELLM_BASE_URL is set on the server but not used.')
  ).toContainText('Add it to PANOPTES_LITELLM_ALLOWED_HOSTS');
  await panel.getByRole('button', { name: 'Save gateway' }).click();
  await expect(panel.getByRole('alert')).toContainText('PANOPTES_LITELLM_ALLOWED_HOSTS');
});

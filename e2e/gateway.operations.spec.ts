// An AI gateway whose key only the worker has, set up on the models screen: attest it without
// typing a key, let the worker read the model list, choose a model, and refuse a save from a page
// that still shows the gateway calls went to before.
import { randomBytes } from 'node:crypto';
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
const EMPTY_KEY = 'sk-empty-list-key-12345';
const MODEL = 'PANOPTES_LITELLM_MODEL';
const VAULT = 'PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE';
const previousModel = process.env[MODEL];
const previousVault = process.env[VAULT];
const before = process.env[BASE_URL];
let dir: string;
let gateway: Server;
let address: string;

test.beforeAll(async () => {
  dir = mkdtempSync(path.join(tmpdir(), 'panoptes-e2e-gateway-'));
  writeFileSync(path.join(dir, 'vault.key'), randomBytes(32).toString('hex'), { mode: 0o400 });
  gateway = createServer((request, response) => {
    const empty = request.headers.authorization === `Bearer ${EMPTY_KEY}`;
    const allowed = empty || request.headers.authorization === `Bearer ${KEY}`;
    response.writeHead(allowed ? 200 : 401, { 'content-type': 'application/json' });
    if (empty && request.url === '/model/info') {
      response.end(JSON.stringify({ data: [] }));
      return;
    }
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
test.afterEach(() => {
  if (previousModel === undefined) delete process.env[MODEL];
  else process.env[MODEL] = previousModel;
  if (previousVault === undefined) delete process.env[VAULT];
  else process.env[VAULT] = previousVault;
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

test('A saved model matching the server default stays editable after reload', async ({
  page,
  desk,
}) => {
  process.env[MODEL] = 'Review-Standard';
  const panel = page.getByRole('region', { name: /Multi-LLM provider selector/ });
  const select = () => panel.getByRole('button', { name: /^LiteLLM/ }).click();
  const model = panel.getByLabel('Default model');
  const save = panel.getByRole('button', { name: 'Save gateway' });
  await page.goto(desk.origin + '/models');
  await select();
  await expect(model).toHaveValue('');
  await expect(model).toHaveAttribute('placeholder', 'litellm/Review-Standard');
  await model.fill('anthropic/*');
  await save.click();
  await expect(panel.getByRole('alert')).toContainText('Enter one exact model name');
  await model.fill('Review-Standard');
  await save.press('Enter');
  await expect(panel.getByText('Gateway settings saved.', { exact: false })).toBeVisible();
  await page.reload();
  await select();
  await expect(model).toHaveValue('litellm/Review-Standard');
  await model.clear();
  await save.click();
  await expect(panel.getByText('Gateway settings saved.', { exact: false })).toBeVisible();
  process.env[MODEL] = 'New-Default';
  await page.reload();
  await select();
  await expect(model).toHaveValue('');
  await expect(model).toHaveAttribute('placeholder', 'litellm/New-Default');

  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.reload();
  await select();
  await expect(panel.getByText(/Only workspace administrators/)).toBeVisible();
  await expect(model).toHaveCount(0);
  await expect(save).toHaveCount(0);
  await expect(panel.getByRole('button', { name: 'Discover models' })).toHaveCount(0);
});

test('Discovery follows the saved address and key and discards late answers', async ({
  page,
  desk,
}) => {
  process.env[VAULT] = path.join(dir, 'vault.key');
  const panel = page.getByRole('region', { name: /Multi-LLM provider selector/ });
  const button = (name: string) => panel.getByRole('button', { name, exact: true });
  const listed = panel.getByLabel('Models on the gateway');
  const endpoint = panel.getByLabel('LiteLLM gateway URL');
  const key = panel.getByLabel(/LiteLLM virtual key/);
  const discover = button('Discover models');
  const saveAndDiscover = async (value: string) => {
    await key.fill(value);
    await expect(listed).toHaveCount(0);
    await expect(button('Test connection')).toBeDisabled();
    await expect(panel.getByText(/before testing the connection/)).toBeVisible();
    const reload = page.waitForResponse('**/models.providers_list');
    await button('Save gateway').click();
    await reload;
    await expect(key).toHaveValue('');
    await discover.click();
  };
  await page.goto(desk.origin + '/models');
  await panel.getByRole('button', { name: /^LiteLLM/ }).click();
  await saveAndDiscover(KEY);
  await expect(listed).toBeVisible();
  await endpoint.fill(address + '/other');
  await expect(listed).toHaveCount(0);
  await expect(discover).toHaveCount(0);
  await endpoint.clear();

  const held = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  const finished = Promise.withResolvers<void>();
  await page.route(
    '**/models.provider_models_list',
    async (route) => {
      const response = await route.fetch();
      held.resolve();
      await release.promise;
      await route.fulfill({ response });
      finished.resolve();
    },
    { times: 1 }
  );
  await discover.click();
  await held.promise;
  try {
    await expect(button('Discovering...')).toBeVisible();
    await endpoint.fill(address + '/next');
  } finally {
    release.resolve();
  }
  await finished.promise;
  await endpoint.clear();
  await expect(discover).toBeEnabled();
  await expect(listed).toHaveCount(0);
  await discover.click();
  await expect(listed).toBeVisible();
  await panel.getByRole('button', { name: /^OpenRouter/ }).click();
  await panel.getByRole('button', { name: /^LiteLLM/ }).click();
  await expect(listed).toHaveCount(0);
  await discover.click();
  await expect(listed).toBeVisible();
  await saveAndDiscover('sk-invalid-key-12345');
  await expect(panel.getByRole('alert')).toContainText('Model discovery failed');
  await saveAndDiscover(EMPTY_KEY);
  await expect(panel.getByText('0 models found.')).toBeVisible();
  await saveAndDiscover(KEY);
  await expect(listed).toBeVisible();
  await button('Remove key').click();
  const dialog = page.getByRole('dialog');
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  await expect(listed).toBeVisible();
  await button('Remove key').click();
  await dialog.getByRole('button', { name: 'Remove key' }).click();
  await expect(dialog).toBeHidden();
  await expect(listed).toHaveCount(0);
  await discover.click();
  await expect(panel.getByText('Only the worker has the gateway key')).toBeVisible();
});

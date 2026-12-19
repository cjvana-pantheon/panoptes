import type { Page } from '@playwright/test';
import { z } from 'zod';
import { expect, test } from './desk.js';

const metadata = {
  repository: 'demo/shop',
  workspace: 'apps/cart',
  branch: 'main',
  commit_sha: '1'.repeat(40),
};
const one = {
  rule: 'field-label',
  severity: 'medium',
  line: 15,
  path: 'src/address.ts',
  fingerprint: 'shipping-label',
};
const issues = (...items: unknown[]) => ({
  format: 'issues-v1',
  tool: 'Layout checks',
  issues: items,
});
const input = (page: Page, label: string) => page.getByLabel(label, { exact: true });
const history = (page: Page) => page.getByRole('region', { name: 'Import history' });
const submit = (page: Page) => page.getByRole('button', { name: 'Import report', exact: true });
const preview = (page: Page) => page.getByRole('button', { name: 'Preview report', exact: true });
const receipt = (page: Page) => page.getByRole('dialog', { name: 'Report receipt' });

async function choose(page: Page, data: unknown) {
  const buffer = data instanceof Uint8Array ? Buffer.from(data) : Buffer.from(JSON.stringify(data));
  await input(page, 'Report file').setInputFiles({
    name: 'existing.json',
    mimeType: 'application/json',
    buffer,
  });
}
async function source(page: Page) {
  await input(page, 'Repository').fill(metadata.repository);
  await input(page, 'Workspace folder').fill(metadata.workspace);
  await input(page, 'Branch').fill(metadata.branch);
  await input(page, 'Full commit SHA').fill(metadata.commit_sha);
}
async function upload(
  page: Page,
  origin: string,
  report: unknown,
  fields: Partial<typeof metadata> = {}
) {
  const endpoint = origin + '/api/v1/capabilities/intake.';
  const headers = { origin };
  const data = { ...metadata, ...fields, report: JSON.stringify(report) };
  const check = await page.request.post(endpoint + 'preview', { headers, data });
  expect(check.ok()).toBe(true);
  const { result } = z
    .object({ result: z.object({ digest: z.string() }) })
    .parse(await check.json());
  const send = await page.request.post(endpoint + 'apply', {
    headers,
    data: { ...data, digest: result.digest },
  });
  expect(send.ok()).toBe(true);
}

test('a member corrects a file, confirms its source and opens the finding after reload', async ({
  page,
  desk,
}) => {
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.goto(desk.origin + '/intake');
  const form = page.getByRole('form', { name: 'Import a report' });
  await expect(history(page)).toContainText('No receipts yet');
  await expect(form.locator('[aria-current="step"]')).toHaveText('Source');
  await expect(
    form.getByRole('list', { name: 'Import progress' }).getByRole('listitem')
  ).toHaveText(['Source', 'Preview', 'Receipt']);
  await preview(page).click();
  await expect(input(page, 'Repository')).toBeFocused();
  await source(page);
  for (const bytes of [Buffer.alloc(0), Buffer.alloc(448 * 1024 + 1)]) {
    await choose(page, bytes);
    await preview(page).click();
    await expect(form.getByRole('alert')).toContainText('448 KiB');
  }
  await choose(page, Buffer.from([255]));
  await preview(page).click();
  await expect(form.getByRole('alert')).toContainText('UTF-8');
  await choose(page, Buffer.from('{'));
  await preview(page).click();
  await expect(form.getByRole('alert')).toContainText('valid UTF-8 JSON');
  await choose(page, issues({ ...one, path: '../outside.ts' }));
  await preview(page).click();
  await expect(form.getByRole('alert')).toContainText('Use Issues v1 with a tool name');
  await choose(page, issues(one));
  await input(page, 'Workspace folder').fill('../cart');
  await preview(page).click();
  await expect(form.getByRole('alert')).toContainText('Use a workspace folder');
  await expect(input(page, 'Workspace folder')).toBeFocused();
  await expect(input(page, 'Workspace folder')).toHaveAccessibleDescription(
    /Use a workspace folder/
  );
  await input(page, 'Workspace folder').fill(metadata.workspace);
  await input(page, 'Full commit SHA').fill('123');
  await preview(page).click();
  await expect(form.getByRole('alert')).toContainText('40 or 64');
  await expect(input(page, 'Full commit SHA')).toBeFocused();
  await expect(input(page, 'Full commit SHA')).toHaveAttribute('aria-invalid', 'true');
  await input(page, 'Full commit SHA').fill(metadata.commit_sha);
  await input(page, 'Report channel (optional)').fill('Customer forms');
  const gate = Promise.withResolvers<void>();
  await page.route(
    '**/capabilities/intake.preview',
    async (route) => {
      await gate.promise;
      await route.continue();
    },
    { times: 1 }
  );
  await preview(page).click();
  try {
    await expect(form.getByRole('button', { name: 'Reading report...' })).toBeDisabled();
    await expect(input(page, 'Report file')).toBeDisabled();
  } finally {
    gate.resolve();
  }
  await expect(form.getByRole('status')).toBeFocused();
  await expect(form).toContainText('apps/cart/src/address.ts:15');
  await expect(form).toContainText(metadata.commit_sha);
  const review = form.getByRole('region', { name: 'Preview' });
  await expect(form.locator('[aria-current="step"]')).toHaveText('Preview');
  for (const text of [...Object.values(metadata), 'Customer forms']) {
    await expect(review.getByText(text, { exact: true })).toBeVisible();
  }
  await page.keyboard.press('Tab');
  await expect(submit(page)).toBeFocused();
  await input(page, 'Branch').fill('release/web');
  await expect(submit(page)).toHaveCount(0);
  await preview(page).click();
  await expect(submit(page)).toBeVisible();
  expect(await desk.app`select id from intake_reports`).toHaveLength(0);
  await submit(page).click();
  await expect(form).toContainText('Report imported.');
  await expect(input(page, 'Report file')).toHaveValue('');
  await expect(form.locator('[aria-current="step"]')).toHaveText('Receipt');
  await expect(form.getByRole('status')).toBeFocused();
  await page.keyboard.press('Tab');
  const open = page.getByRole('button', { name: 'View saved receipt' });
  await expect(open).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(receipt(page)).toContainText('Customer forms');
  await expect(receipt(page)).toContainText('release/web');
  await expect(receipt(page)).toContainText('First report');
  await page.keyboard.press('Escape');
  await expect(open).toBeFocused();
  await page.reload();
  await history(page).getByRole('button', { name: 'View receipt' }).click();
  await receipt(page).getByRole('link', { name: 'Layout checks / field-label' }).click();
  await expect(page).toHaveURL(/\/findings\/[0-9a-f-]+$/);
  await expect(page.getByRole('heading', { name: 'Layout checks / field-label' })).toBeVisible();
});

test('receipt comparisons show existing observations without closing an omitted issue', async ({
  page,
  desk,
}) => {
  const repeated = { ...one, rule: 'line-length' };
  const prior = Array.from({ length: 22 }, (_, i) => ({ ...one, rule: 'previous-' + i }));
  await upload(page, desk.origin, issues(...prior, one, repeated));
  await upload(
    page,
    desk.origin,
    issues({ ...one, line: 27, severity: 'high' }, repeated, { ...one, rule: 'hint' }),
    { commit_sha: '2'.repeat(40) }
  );
  await page.goto(desk.origin + '/intake');
  await history(page).getByRole('button', { name: 'View receipt' }).first().click();
  const dialog = receipt(page);
  await page.route('**/capabilities/intake.compare', (route) => route.abort(), { times: 1 });
  await dialog.getByRole('button', { name: 'Compare with previous' }).click();
  await expect(dialog.getByRole('alert')).toBeVisible();
  await dialog.getByRole('button', { name: 'Try again' }).click();
  await expect(dialog).toContainText('1 added / 1 changed / 22 omitted / 1 unchanged');
  await expect(dialog).toContainText('Previously medium, line 15');
  await expect(dialog.getByRole('button', { name: 'Close' })).toBeInViewport();
  await expect(dialog).toContainText(metadata.commit_sha);
  await dialog.getByRole('button', { name: 'Next page' }).click();
  await expect(dialog.getByRole('listitem')).toHaveCount(4);
  await dialog.getByRole('button', { name: 'Previous page' }).click();
  await expect(dialog.getByRole('listitem')).toHaveCount(20);
  await dialog.getByRole('button', { name: 'Show entries' }).click();
  await expect(dialog.getByRole('listitem')).toHaveCount(3);
  await dialog.getByRole('button', { name: 'Close' }).click();
  expect(await desk.app`select id from findings where status='open'`).toHaveLength(25);
});

test('components, report filters, history and entry pagination survive a refresh', async ({
  page,
  desk,
}) => {
  for (let i = 0; i < 8; i++) await upload(page, desk.origin, issues(), { branch: 'job-' + i });
  await page.route('**/capabilities/intake.history', (route) => route.abort(), { times: 1 });
  await page.goto(desk.origin + '/intake');
  const list = history(page);
  await expect(list.getByRole('alert')).toBeVisible();
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await expect(list.getByRole('listitem')).toHaveCount(8);
  await source(page);
  await choose(page, {
    bomFormat: 'CycloneDX',
    specVersion: '1.7',
    version: 1,
    components: Array.from({ length: 23 }, (_, i) => ({
      type: 'library',
      name: 'component-' + i,
      version: '1.2',
    })),
  });
  await preview(page).click();
  await expect(page.getByText('Sample of 8 entries')).toBeVisible();
  await submit(page).click();
  await page.getByRole('button', { name: 'View saved receipt' }).click();
  const dialog = receipt(page);
  await expect(dialog.getByRole('listitem')).toHaveCount(20);
  await expect(dialog.getByRole('button', { name: 'Close' })).toBeInViewport();
  await dialog.getByRole('button', { name: 'Next page' }).click();
  await expect(dialog.getByRole('listitem')).toHaveCount(3);
  await dialog.getByRole('button', { name: 'Previous page' }).click();
  await expect(dialog.getByRole('listitem')).toHaveCount(20);
  await dialog.getByRole('button', { name: 'Close' }).click();
  await list.getByRole('button', { name: 'Next page' }).click();
  await expect(list.getByRole('listitem')).toHaveCount(1);
  await page.route('**/capabilities/intake.get', (route) => route.abort(), { times: 1 });
  await list.getByRole('button', { name: 'View receipt' }).click();
  await expect(dialog.getByRole('alert')).toBeVisible();
  await dialog.getByRole('button', { name: 'Try again' }).click();
  await expect(dialog).toContainText('No entries were saved.');
  await page.keyboard.press('Escape');
  await list.getByRole('button', { name: 'Previous page' }).click();
  await expect(list.getByRole('listitem')).toHaveCount(8);
  await input(page, 'Format').selectOption('cyclonedx');
  await list.getByRole('button', { name: 'Filter history' }).click();
  await expect(list.getByRole('listitem')).toHaveCount(1);
  await expect(list).toContainText('23 components');
  await input(page, 'Search reports').fill('missing');
  await input(page, 'Search reports').press('Enter');
  await expect(list).toContainText('No reports match');
  await list.getByRole('button', { name: 'Clear filters' }).click();
  await expect(list.getByRole('listitem')).toHaveCount(8);
  await input(page, 'Search reports').fill('job-2');
  await list.getByRole('button', { name: 'Filter history' }).click();
  await expect(list.getByRole('listitem')).toHaveCount(1);
  await expect(list).toContainText('job-2');
  await page.reload();
  await expect(list).toContainText('23 components');
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= document.documentElement.clientWidth
    )
  ).toBe(true);
});

test('a retired source can be corrected and a lost reply retried safely', async ({
  page,
  desk,
}) => {
  await desk.owner`insert into assets(key,kind,name,retired_at) values('repo:demo/shop','repo','Archived shop',now())`;
  await page.goto(desk.origin + '/intake');
  await source(page);
  const item = {
    ruleId: 'spacing',
    level: 'note',
    locations: [{ physicalLocation: { artifactLocation: { uri: 'src/grid.tsx' } } }],
    message: { text: 'Omitted detail' },
  };
  await choose(page, {
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'Review' } }, results: [item, item, { kind: 'pass' }] }],
  });
  await preview(page).click();
  const form = page.getByRole('form', { name: 'Import a report' });
  await expect(form).toContainText('1 issue / 1 duplicate / 1 skipped');
  await expect(form).not.toContainText('Omitted detail');
  await submit(page).click();
  await expect(form.getByRole('alert')).toContainText('preview again');
  expect(await desk.app`select id from intake_reports`).toHaveLength(0);
  await input(page, 'Repository').fill('demo/active');
  await preview(page).click();
  const released = Promise.withResolvers<void>();
  await page.route(
    '**/capabilities/intake.apply',
    async (route) => {
      const reply = await route.fetch();
      expect(reply.ok()).toBe(true);
      await released.promise;
      await route.abort();
    },
    { times: 1 }
  );
  await submit(page).click();
  try {
    await expect(form.getByRole('button', { name: 'Importing...' })).toBeDisabled();
    await expect(input(page, 'Report file')).toBeDisabled();
    await expect.poll(async () => (await desk.app`select id from intake_reports`).length).toBe(1);
  } finally {
    released.resolve();
  }
  await expect(form.getByRole('alert')).toBeVisible();
  await submit(page).click();
  await expect(form).toContainText('Already imported. No changes made.');
  expect(await desk.app`select id from intake_reports`).toHaveLength(1);
  expect(await desk.app`select id from findings`).toHaveLength(1);
});

test('workspace navigation scopes history and prefills source without exposing identifiers in the address', async ({
  page,
  desk,
}) => {
  await upload(page, desk.origin, issues(one));
  await upload(page, desk.origin, issues(one), { workspace: 'apps/cart-admin' });
  await upload(page, desk.origin, issues(one), { repository: 'demo/shop-demo' });
  await page.goto(desk.origin + '/workspaces');
  await page.getByRole('button', { name: 'View CI reports' }).first().click();
  await expect(page).toHaveURL(desk.origin + '/intake');
  const repo = await input(page, 'Repository').inputValue();
  const workspace = await input(page, 'Workspace folder').inputValue();
  expect(repo).not.toBe('');
  expect(workspace).not.toBe('.');
  const list = history(page);
  await expect(list.getByRole('listitem')).toHaveCount(1);
  await expect(list.getByRole('listitem')).toContainText(repo + ' / ' + workspace);
  await page.reload();
  await expect(list.getByRole('listitem')).toHaveCount(1);
  await list.getByRole('button', { name: 'All workspaces' }).click();
  await expect(list.getByRole('listitem')).toHaveCount(3);
  await page.goBack();
  await expect(list.getByRole('listitem')).toHaveCount(1);
});

test('OpenGrep JSON drops snippets before transport, validates the source, saves and filters the history', async ({
  page,
  desk,
}) => {
  await page.goto(desk.origin + '/intake');
  const sample = {
    check_id: 'order-label',
    path: 'src/form.tsx',
    start: { line: 5, col: 1 },
    extra: {
      severity: 'INFO',
      metadata: { tag: 'leave-local' },
      message: 'leave-local',
      lines: 'leave-local',
      is_ignored: false,
    },
  };
  const raw = {
    version: '2.1.0',
    results: [sample],
    paths: { scanned: ['leave-local'] },
    errors: [],
  };
  await source(page);
  await choose(page, { ...raw, errors: [{ message: 'partial' }] });
  await preview(page).click();
  await expect(page.getByRole('alert')).toContainText('complete OpenGrep');
  const requests: string[] = [];
  page.on('request', (r) => {
    if (
      r.url().includes('/capabilities/intake.preview') ||
      r.url().includes('/capabilities/intake.apply')
    )
      requests.push(r.postData() ?? '');
  });
  await choose(page, raw);
  await preview(page).click();
  await expect(page.getByRole('form', { name: 'Import a report' })).toContainText(
    'OpenGrep / order-label'
  );
  await submit(page).click();
  await expect(page.getByText('Report imported.', { exact: false })).toBeVisible();
  expect(requests).toHaveLength(2);
  for (const body of requests) {
    expect(body).toContain('order-label');
    expect(body).not.toContain('leave-local');
  }
  await page.reload();
  await input(page, 'Format').selectOption('opengrep');
  await page.getByRole('button', { name: 'Filter history' }).click();
  await history(page).getByRole('button', { name: 'View receipt' }).click();
  await expect(receipt(page)).toContainText('OpenGrep JSON');
  await expect(receipt(page)).toContainText('apps/cart/src/form.tsx');
  await receipt(page).getByRole('link', { name: 'OpenGrep / order-label' }).click();
  await expect(page.getByRole('heading', { name: 'OpenGrep / order-label' })).toBeVisible();
  await page.goto(desk.origin + '/workspaces');
  await expect(page.getByText(/OpenGrep JSON/).first()).toBeVisible();
});

test('drop a local report, change or remove the selection and discard a prior preview', async ({
  page,
  desk,
}) => {
  await page.goto(desk.origin + '/intake');
  await source(page);
  const picker = input(page, 'Report file');
  const selected = page.getByRole('button', { name: 'Remove selected file' });
  const alert = page.getByRole('form', { name: 'Import a report' }).getByRole('alert');
  let posts = 0;
  page.on('request', (request) => {
    if (request.url().includes('/capabilities/intake.preview')) posts++;
  });
  const drop = async (names: string[]) => {
    const dataTransfer = await page.evaluateHandle(
      ({ names, doc }) => {
        const data = new DataTransfer();
        if (!names.length) data.setData('text/plain', 'a web link');
        for (const name of names)
          data.items.add(new File([JSON.stringify(doc)], name, { type: 'application/json' }));
        return data;
      },
      { names, doc: issues(one) }
    );
    await picker.dispatchEvent('dragover', { dataTransfer });
    await picker.dispatchEvent('drop', { dataTransfer });
    await dataTransfer.dispose();
  };
  const name = '🧾-résumé-' + 'checkout-'.repeat(22) + '.json';
  await drop([name]);
  await expect(page.getByText(name, { exact: true })).toBeVisible();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
  ).toBeLessThanOrEqual(1);
  await drop([]);
  await expect(page.getByText(name, { exact: true })).toBeVisible();
  expect(posts).toBe(0);
  await preview(page).click();
  await expect(submit(page)).toBeVisible();
  await drop(['one.json', 'two.json']);
  await expect(submit(page)).toHaveCount(0);
  await expect(alert).toHaveText('Drop one report at a time.');
  await expect(picker).toHaveValue('');
  await expect(picker).toBeFocused();
  await drop(['only.json']);
  await expect(alert).toHaveCount(0);
  await preview(page).click();
  await expect(submit(page)).toBeVisible();
  await selected.press('Enter');
  await expect(picker).toBeFocused();
  await expect(picker).toHaveValue('');
  await expect(submit(page)).toHaveCount(0);
  const opening = page.waitForEvent('filechooser');
  await picker.press('Enter');
  const chooser = await opening;
  await chooser.setFiles({
    name: 'review.json',
    mimeType: 'application/json',
    buffer: Buffer.from(JSON.stringify(issues(one))),
  });
  await expect(page.getByText('review.json', { exact: true })).toBeVisible();
  await picker.dispatchEvent('cancel');
  await expect(page.getByText('review.json', { exact: true })).toBeVisible();
  await preview(page).click();
  await expect(submit(page)).toBeVisible();
  await drop(['changed.json']);
  await expect(submit(page)).toHaveCount(0);
  await expect(page.getByText('changed.json')).toBeVisible();
  const gate = Promise.withResolvers<void>();
  await page.route(
    '**/capabilities/intake.preview',
    async (route) => {
      await gate.promise;
      await route.continue();
    },
    { times: 1 }
  );
  await preview(page).click();
  try {
    await expect(picker).toBeDisabled();
    await expect(selected).toBeDisabled();
    await drop(['during-request.json']);
    await expect(page.getByText('changed.json')).toBeVisible();
  } finally {
    gate.resolve();
  }
  await submit(page).click();
  await expect(page.getByText(/Report imported\./)).toBeVisible();
  await expect(picker).toHaveValue('');
  await expect(selected).toHaveCount(0);
  await expect(history(page).getByRole('listitem')).toHaveCount(1);
});

test('the example shows the full source and preserves a pending upload when access is refused', async ({
  page,
  desk,
}) => {
  await page.goto(desk.origin + '/intake');
  const form = page.getByRole('form', { name: 'Import a report' });
  await source(page);
  await choose(page, issues(one));
  const example = page.getByRole('button', { name: 'Try an example' });
  await example.press('Enter');
  const dialog = page.getByRole('dialog', { name: 'Example reports' });
  await expect(dialog.getByRole('status')).toContainText('2 issues');
  await expect(dialog.getByText('orchard/storefront', { exact: true })).toBeVisible();
  await expect(dialog.getByText('apps/checkout', { exact: true })).toBeVisible();
  await expect(dialog.getByText('main', { exact: true })).toBeVisible();
  await expect(dialog.getByText('Checkout review', { exact: true })).toBeVisible();
  await expect(dialog.getByText('a'.repeat(40), { exact: true })).toBeVisible();
  await expect(dialog.locator('[data-variant="primary"]')).toHaveAccessibleName('Download example');
  await dialog.getByText('View example JSON').press('Enter');
  await page.keyboard.press('Tab');
  const json = dialog.getByRole('region', { name: 'Example JSON' });
  await expect(json).toBeFocused();
  await json.press('End');
  await expect.poll(() => json.evaluate((el) => el.scrollTop)).toBeGreaterThan(0);
  await page.keyboard.press('Escape');
  await expect(example).toBeFocused();
  await expect(form.getByText('existing.json', { exact: true })).toBeVisible();
  await expect(input(page, 'Repository')).toHaveValue(metadata.repository);
  await page.route(
    '**/capabilities/intake.preview',
    (route) =>
      route.fulfill({
        status: 403,
        json: { error: { code: 'forbidden' } },
      }),
    { times: 1 }
  );
  await preview(page).press('Enter');
  await expect(form.getByRole('alert')).toContainText('administrator');
  await expect(submit(page)).toHaveCount(0);
  await expect(form.getByText('existing.json', { exact: true })).toBeVisible();
  await preview(page).press('Enter');
  await expect(form.getByRole('status')).toContainText('1 issue');
  await expect(form.getByRole('alert')).toHaveCount(0);
  await expect(form.locator('[data-variant="primary"]')).toHaveAccessibleName('Import report');
  expect(await desk.app`select id from intake_reports`).toHaveLength(0);
});

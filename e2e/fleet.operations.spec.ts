import { randomUUID } from 'node:crypto';
import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import { expect, test } from './desk.js';

const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true });

async function checkPage(page: Page, label: string) {
  await page.evaluate(async () => {
    await Promise.all(document.getAnimations().map((a) => a.finished.catch(() => {})));
  });
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(
    results.violations.map((r) => [r.id, r.nodes[0]?.target, r.nodes[0]?.failureSummary]),
    label
  ).toEqual([]);
  const fits = await page.evaluate(
    () =>
      document.documentElement.scrollWidth <= innerWidth + 1 &&
      [...document.querySelectorAll('dialog[open]')].every(
        (d) => d.scrollWidth <= d.clientWidth + 1
      )
  );
  expect(fits, label).toBe(true);
  await page.screenshot({ path: test.info().outputPath(label + '.png'), fullPage: true });
}

async function send(page: Page, origin: string, name: string, data: object) {
  const reply = await page.request.post(origin + '/api/v1/capabilities/' + name, {
    headers: { origin },
    data,
  });
  expect(reply.status(), `${name}: ${await reply.text()}`).toBe(200);
}

const KERNEL = {
  purl: 'pkg:deb/debian/linux-image@6.1.0',
  ecosystem: 'deb',
  package_name: 'linux-image',
  version: '6.1.0',
  source_layer: 'kernel',
  vulnerabilities: [{ id: 'CVE-2026-90001', severity: 'high' }],
};
const OPENSSL = {
  purl: 'pkg:deb/debian/openssl@3.0.11',
  ecosystem: 'deb',
  package_name: 'openssl',
  version: '3.0.11',
  source_layer: 'os_package',
  vulnerabilities: [],
};

async function failPendingSave(page: Page, operation: string, save: string) {
  const held = Promise.withResolvers<void>();
  await page.route(
    '**/api/v1/capabilities/' + operation,
    async (route) => {
      await held.promise;
      await route.abort();
    },
    { times: 1 }
  );
  try {
    await button(page, save).click();
    const form = page.locator('form').filter({ has: button(page, 'Saving...') });
    await expect(form).toBeVisible();
    await expect(form.locator('input:enabled, select:enabled, textarea:enabled')).toHaveCount(0);
  } finally {
    held.resolve();
  }
  await expect(button(page, save)).toBeEnabled();
  await expect(
    page
      .locator('form')
      .filter({ has: button(page, save) })
      .getByRole('alert')
  ).toBeVisible();
}

async function seedFleet(page: Page, origin: string) {
  await send(page, origin, 'cloudposture.account_upsert', {
    provider: 'gcp',
    account_key: 'acme-cloud',
    display_name: 'Acme Cloud',
  });
  const now = new Date().toISOString();
  const host = (name: string, fields: object, software: object[] | null) => ({
    resource_kind: 'vm_instance',
    resource_uid: name,
    name,
    cloud_project: 'acme-prod',
    os_name: 'cos',
    os_build_id: '125.19216.104.100',
    os_build_source: 'agent',
    patch_status: 'pending_patch',
    ...fields,
    ...(software === null
      ? {}
      : {
          software,
          software_snapshot: {
            id: randomUUID(),
            taken_at: now,
            finalize: true,
            expected_count: software.length,
          },
        }),
  });
  await send(page, origin, 'inventory.fleet_ingest', {
    account_key: 'acme-cloud',
    resources: [
      host('edge-01', { trust_level: 'tl1', owner_team: 'edge', exposure: 'public' }, [
        KERNEL,
        OPENSSL,
      ]),
      host('edge-02', { owner_team: 'edge' }, [KERNEL]),
      host('ledger-01', { os_build_id: null, os_build_source: null }, [OPENSSL]),
      host('batch-01', { patch_status: 'current' }, null),
    ],
  });
}

test('shows what is covered and finds affected resources', async ({ page, desk }) => {
  const main = page.getByRole('main');
  await page.goto(desk.origin + '/fleet');
  await expect(page.getByRole('heading', { level: 1, name: 'Fleet inventory' })).toBeVisible();
  await expect(main.getByText('No cloud resources yet.')).toBeVisible();
  await checkPage(page, 'coverage-empty');

  await seedFleet(page, desk.origin);
  await button(page, 'Refresh').click();
  const coverage = main.getByRole('region', { name: 'Coverage', exact: true });
  await expect(coverage.getByRole('heading', { name: 'Partly covered' })).toBeVisible();
  await expect(coverage).toContainText('3 of 4 with packages');
  await expect(coverage.getByRole('listitem').filter({ hasText: 'no package list' })).toContainText(
    '1'
  );
  await expect(
    coverage.getByRole('listitem').filter({ hasText: 'unknown OS build' })
  ).toContainText('1');
  await checkPage(page, 'coverage');

  await button(page, 'Find affected').first().click();
  const lookup = main.getByRole('region', { name: 'Find affected resources' });
  const go = lookup.getByRole('button', { name: 'Find affected' });
  const result = main.getByRole('region', { name: 'Affected resources', exact: true });
  await go.click();
  await expect(lookup.getByRole('alert')).toHaveText(
    'Enter a vulnerability, a package or a fixed build.'
  );
  await lookup.getByLabel('Vulnerability').fill('90001');
  await expect(lookup.getByRole('alert')).toContainText('CVE-2026-90001');
  await lookup.getByLabel('Vulnerability').fill('cve-2026-90001');
  await go.click();
  await expect(result.getByRole('heading', { name: '2 resources affected' })).toBeVisible();
  await expect(result).toContainText('there may be more.');
  await expect(result.getByRole('row').filter({ hasText: 'edge-01' })).toContainText('linux-image');
  await checkPage(page, 'affected');

  await lookup.getByLabel('Vulnerability').fill('CVE-2026-90002');
  await go.click();
  await expect(
    result.getByRole('heading', { name: 'None found, not a clean result' })
  ).toBeVisible();
  await lookup.getByLabel('Vulnerability').fill('');
  await lookup.getByLabel('Fixed OS builds').fill('125.19216.104.126');
  await go.click();
  await expect(result.getByRole('heading', { name: '3 resources affected' })).toBeVisible();
  await expect(result).toContainText('1 resource could not be judged by OS build.');
  await expect(result.getByRole('columnheader', { name: 'OS build' })).toBeAttached();
});

test('previews a rule before it hides resources', async ({ page, desk }) => {
  await seedFleet(page, desk.origin);
  const main = page.getByRole('main');
  const dialog = page.getByRole('dialog');
  const matches = dialog.getByRole('region', { name: 'What the rule matches' });
  await page.goto(desk.origin + '/fleet');
  await button(page, 'Classification rules').click();
  await expect(main.getByText('No rules yet.')).toBeVisible();
  await button(page, 'New rule').click();
  await button(page, 'Save rule').click();
  await expect(dialog.getByRole('alert')).toHaveCount(3);
  await dialog.getByLabel('Name', { exact: true }).fill('edge-hosts');
  await dialog.getByLabel('Resource name (optional)').fill('*');
  await expect(dialog.getByText('at least one character other than')).toBeVisible();
  await dialog.getByLabel('Resource name (optional)').fill('edge-*');
  await dialog.getByLabel('Trust level').selectOption('tl2');
  await button(page, 'See what it matches').click();
  await expect(matches).toContainText('Decides 2 of 4 resources');
  await expect(matches.getByRole('listitem')).toHaveCount(2);
  await checkPage(page, 'rule-form');
  await button(page, 'Save rule').click();
  await expect(dialog).toBeHidden();
  await expect(main.getByText('Rule saved.')).toBeVisible();
  await expect(main.getByRole('listitem').filter({ hasText: 'edge-hosts' })).toContainText(
    'trust level TL2'
  );

  await button(page, 'New rule').click();
  await dialog.getByLabel('Name', { exact: true }).fill('hide-prod');
  await dialog.getByLabel('Priority').fill('200');
  await dialog.getByLabel('Project (optional)').fill('acme-prod');
  await dialog.getByLabel('Leave these resources out of lookups').check();
  await button(page, 'Save rule').click();
  await expect(matches).toContainText('Decides 2 of 4 resources');
  await expect(matches).toContainText('edge-hosts (2)');
  await expect(matches.getByText('Lookups will no longer show 2 of them.')).toBeInViewport();
  const [before] = await desk.owner`select count(*)::int as n from resource_classification_rules`;
  expect(before).toEqual({ n: 1 });
  await dialog.getByLabel('Project (optional)').fill('acme-*');
  await expect(matches).toHaveCount(0);
  await button(page, 'Save rule').click();
  await checkPage(page, 'rule-hides');
  await button(page, 'Save and hide 2').click();
  await expect(dialog).toBeHidden();
  const hidden = main.getByRole('listitem').filter({ hasText: 'hide-prod' });
  await expect(hidden).toContainText('Hides resources');
  await checkPage(page, 'rules');

  await button(page, 'Edit the rule hide-prod').click();
  await dialog.getByLabel('Use this rule').uncheck();
  await button(page, 'Save rule').click();
  await expect(dialog).toBeHidden();
  await expect(hidden).toContainText('Off');
  const [stored] = await desk.owner`select priority, match_project, excluded, enabled
    from resource_classification_rules where name='hide-prod'`;
  expect(stored).toEqual({
    priority: 200,
    match_project: 'acme-*',
    excluded: true,
    enabled: false,
  });
});

test('sets who may send an inventory and how labels are read', async ({ page, desk }) => {
  await seedFleet(page, desk.origin);
  const main = page.getByRole('main');
  const dialog = page.getByRole('dialog');
  const token = (name: string, scopes: string[]) => ({ name, scopes, expires_in_days: 30 });
  await send(page, desk.origin, 'tokens.create', token('Inventory export', ['run']));
  await send(page, desk.origin, 'tokens.create', token('Reader', ['read']));
  await page.goto(desk.origin + '/fleet');
  await button(page, 'Accounts').click();
  await button(page, 'Edit access for Acme Cloud').click();
  await expect(dialog.getByRole('checkbox')).toHaveCount(1);
  await dialog.getByRole('checkbox', { name: /Inventory export/ }).check();
  await dialog.getByLabel('Excluded paths (optional)').fill('**');
  await button(page, 'Save access').click();
  await expect(dialog.getByRole('alert')).toContainText('"**"');
  await dialog.getByLabel('Excluded paths (optional)').fill('/var/lib/docker/*');
  await checkPage(page, 'access-form');
  await failPendingSave(page, 'inventory.ingest_access_set', 'Save access');
  await expect(dialog.getByRole('checkbox', { name: /Inventory export/ })).toBeChecked();
  await expect(dialog.getByLabel('Excluded paths (optional)')).toBeEnabled();
  await expect(dialog.getByLabel('Excluded paths (optional)')).toHaveValue('/var/lib/docker/*');
  await button(page, 'Save access').click();
  await expect(dialog).toBeHidden();
  await expect(main.getByText('Tokens that may send: 1')).toBeVisible();
  await expect(main.getByText('/var/lib/docker/*')).toBeVisible();
  await checkPage(page, 'accounts');

  await button(page, 'Settings').click();
  await expect(button(page, 'Save settings')).toBeDisabled();
  await main.getByLabel('Owner labels').fill('squad\nteam');
  await main.getByLabel('What each environment value means').fill('live = sandbox');
  await button(page, 'Save settings').click();
  await expect(main.getByRole('alert')).toContainText('"live = sandbox"');
  await main.getByLabel('What each environment value means').fill('live = production');
  await failPendingSave(page, 'inventory.settings_set', 'Save settings');
  await expect(main.getByLabel('Owner labels')).toBeEnabled();
  await expect(main.getByLabel('Owner labels')).toHaveValue('squad\nteam');
  await button(page, 'Save settings').click();
  await expect(main.getByText('Settings saved.')).toBeVisible();
  await expect(button(page, 'Save settings')).toBeDisabled();
  await checkPage(page, 'settings');
  const [stored] = await desk.owner`select owner_keys, environment_values from inventory_settings`;
  expect(stored).toEqual({
    owner_keys: ['squad', 'team'],
    environment_values: { live: 'production' },
  });
  await page.reload();
  await button(page, 'Settings').click();
  await expect(main.getByLabel('Owner labels')).toHaveValue('squad\nteam');
});

test('is read-only for a member, and keeps a rule after a failed save', async ({ page, desk }) => {
  await seedFleet(page, desk.origin);
  const main = page.getByRole('main');
  const dialog = page.getByRole('dialog');
  await page.goto(desk.origin + '/fleet');
  await button(page, 'Classification rules').click();
  await button(page, 'New rule').click();
  await dialog.getByLabel('Name', { exact: true }).fill('ledger');
  await dialog.getByLabel('Resource name (optional)').fill('ledger-*');
  await dialog.getByLabel('Owner (optional)').fill('ledger');
  await failPendingSave(page, 'inventory.classification_rule_upsert', 'Save rule');
  await expect(dialog.getByLabel('Owner (optional)')).toBeEnabled();
  await expect(dialog.getByLabel('Owner (optional)')).toHaveValue('ledger');
  await button(page, 'Save rule').click();
  await expect(dialog).toBeHidden();

  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.reload();
  await expect(main.getByText('Only administrators can change')).toBeVisible();
  await button(page, 'Classification rules').click();
  await expect(main.getByRole('heading', { name: 'ledger' })).toBeVisible();
  await expect(main.getByRole('button', { name: /rule/ })).toHaveCount(1);
  await button(page, 'Accounts').click();
  await expect(main.getByRole('heading', { name: 'Acme Cloud' })).toBeVisible();
  await expect(main.getByRole('button', { name: /^Edit access/ })).toHaveCount(0);
  await button(page, 'Settings').click();
  await expect(main.getByLabel('Owner labels')).toBeDisabled();
  await expect(button(page, 'Save settings')).toHaveCount(0);
});

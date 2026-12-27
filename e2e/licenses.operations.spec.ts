import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import { expect, test } from './desk.js';

const path = (name: string) => '**/api/v1/capabilities/licenses.' + name;
const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true });

async function holdCheck(page: Page, fields: string[]) {
  const release = Promise.withResolvers<void>();
  const target = path('evaluate_sbom');
  let requests = 0;
  await page.route(target, async (route) => {
    requests += 1;
    await release.promise;
    await route.continue();
  });
  const submit = button(page, 'Check');
  const request = page.waitForRequest(target);
  try {
    await submit.focus();
    await submit.press('Enter');
    await request;
    const pending = button(page, 'Checking...');
    await expect(pending).toBeFocused();
    await expect(pending).toBeDisabled();
    await page.keyboard.press('Enter');
    for (const label of [
      'What to check',
      'Service (optional)',
      'How the software is used',
      ...fields,
    ]) {
      await expect(page.getByLabel(label, { exact: true })).toBeDisabled();
    }
    await expect(page.getByRole('region', { name: 'Result' })).toHaveCount(0);
  } finally {
    release.resolve();
  }
  await expect(submit).toBeEnabled();
  await page.unroute(target);
  expect(requests).toBe(1);
}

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

test('stores, narrows and switches off a license policy', async ({ page, desk }) => {
  await desk.owner`insert into repos(name,url,branches) values
    ('acme/shop','https://github.com/acme/shop.git',array['main'])`;
  await desk.owner`insert into services(name,owner_account_id,criticality,sensitivity,changed_by)
    values('Ledger API',${desk.accountId},'high','internal',${desk.accountId})`;
  const main = page.getByRole('main');
  const dialog = page.getByRole('dialog');
  await page.goto(desk.origin + '/licenses');
  await expect(page.getByRole('heading', { level: 1, name: 'Licenses' })).toBeVisible();
  await expect(main.getByRole('heading', { name: 'Built-in policy' })).toBeVisible();
  await checkPage(page, 'policies-empty');

  await button(page, 'New policy').click();
  await expect(dialog.getByLabel('Applies to')).toHaveValue('org');
  await expect(dialog.getByLabel('Strong copyleft')).toHaveValue('deny');
  await dialog.getByLabel('How the software is used').selectOption('saas_internal');
  await expect(dialog.getByLabel('Strong copyleft')).toHaveValue('allow');
  await dialog.getByLabel('Unknown').selectOption('deny');
  await dialog.getByLabel('Always allow (optional)').fill('GPL-*');
  await button(page, 'Save policy').click();
  await expect(dialog.getByRole('alert')).toContainText('"GPL-*"');
  await expect(dialog.getByLabel('Always allow (optional)')).toHaveAttribute(
    'aria-invalid',
    'true'
  );
  await dialog.getByLabel('Always allow (optional)').fill('LGPL-3.0-only\n');
  await dialog.getByLabel('Always deny (optional)').fill('SSPL-1.0\nBUSL-1.1');
  await dialog.getByLabel('Your own packages (optional)').fill('@acme/*');
  await checkPage(page, 'policy-form');
  await button(page, 'Save policy').click();
  await expect(dialog).toBeHidden();
  await expect(main.getByText('Policy saved for Organization.')).toBeVisible();
  await expect(main.getByRole('heading', { name: 'Built-in policy' })).toHaveCount(0);
  await expect(main.getByText('SSPL-1.0, BUSL-1.1')).toBeVisible();
  const [org] = await desk.owner`select distribution_context,unknown_action,deny_licenses,
    first_party_packages,active from license_policies where scope_kind='org'`;
  expect(org).toEqual({
    distribution_context: 'saas_internal',
    unknown_action: 'deny',
    deny_licenses: ['SSPL-1.0', 'BUSL-1.1'],
    first_party_packages: ['@acme/*'],
    active: true,
  });

  await button(page, 'New policy').click();
  await expect(dialog.getByLabel('Applies to').getByRole('option')).toHaveText([
    'Repository',
    'Service',
  ]);
  await expect(dialog.getByLabel('Unknown')).toHaveValue('deny');
  await button(page, 'Save policy').click();
  await expect(dialog.getByRole('alert')).toHaveText('Choose a repository.');
  await dialog.getByLabel('Repository', { exact: true }).selectOption('acme/shop');
  await button(page, 'Save policy').click();
  await expect(main.getByRole('heading', { name: 'acme/shop' })).toBeVisible();
  await button(page, 'New policy').click();
  await expect(dialog.getByRole('option', { name: 'acme/shop (has a policy)' })).toBeDisabled();
  await dialog.getByLabel('Applies to').selectOption('service');
  await dialog.getByLabel('Service', { exact: true }).selectOption({ label: 'Ledger API' });
  await expect(dialog.getByText('check that it is not looser')).toBeVisible();
  await button(page, 'Save policy').click();
  await expect(main.getByRole('heading', { name: 'Ledger API' })).toBeVisible();

  await button(page, 'Edit the policy for Organization').click();
  await dialog.getByLabel('Use this policy').uncheck();
  await button(page, 'Save policy').click();
  await expect(main.getByRole('heading', { name: 'Built-in policy' })).toBeVisible();
  await expect(main.getByRole('listitem').filter({ hasText: 'Organization' })).toContainText('Off');
  await checkPage(page, 'policies-stored');
});

test('adds a rule that ends, shows its use and revokes it in two steps', async ({ page, desk }) => {
  await desk.owner`insert into license_ignore_rules
    (package_pattern,ecosystem,rationale,created_by,expires_at,last_evaluated_at,evaluated_on)
    values('left-pad','npm','Kept until the rewrite.',${desk.accountId},now()+interval '5 days',
      now(),'{}'),
    ('old-charts','npm','Replaced.',${desk.accountId},now()+interval '1 second',null,'{}')`;
  const main = page.getByRole('main');
  const dialog = page.getByRole('dialog');
  await page.goto(desk.origin + '/licenses');
  await button(page, 'Ignore rules').click();
  await expect(
    main.getByRole('heading', { name: 'Package left-pad, Ecosystem npm' })
  ).toBeVisible();
  await button(page, 'New rule').click();
  await button(page, 'Add rule').click();
  await expect(dialog.getByRole('alert')).toHaveCount(2);
  await expect(dialog.getByText('Name at least one package')).toBeVisible();
  await dialog.getByLabel('Package (optional)').fill('acme-charts');
  await dialog.getByLabel('License (optional)').fill('MIT OR GPL-3.0-only');
  await dialog.getByLabel('Why this is acceptable').fill('Only the MIT part is used.');
  await dialog.getByLabel('Last day').fill('2099-01-01');
  await button(page, 'Add rule').click();
  await expect(dialog.getByRole('alert')).toHaveCount(2);
  await checkPage(page, 'rule-form');
  await dialog.getByLabel('License (optional)').fill('LGPL-2.1-only');
  const last = await dialog.getByLabel('Last day').getAttribute('max');
  if (!last) throw new Error('Expected a last day');
  await dialog.getByLabel('Last day').fill(last);
  await dialog.getByLabel('Ticket (optional)').fill('SEC-100');
  await button(page, 'Add rule').click();
  await expect(dialog).toBeHidden();
  await expect(main.getByText('Rule added. It applies from the next scan.')).toBeVisible();
  const added = main.getByRole('listitem').filter({ hasText: 'acme-charts' });
  await expect(added).toContainText('Ticket SEC-100');
  await expect(added).toContainText('No scan has matched it.');
  await checkPage(page, 'rules');

  await added.getByRole('button', { name: /^Revoke the rule/ }).click();
  await button(page, 'Keep').click();
  await added.getByRole('button', { name: /^Revoke the rule/ }).click();
  await button(page, 'Confirm revoke').click();
  await expect(main.getByText('Rule revoked.')).toBeVisible();
  await expect(added).toHaveCount(0);
  await main.getByLabel('Show').selectOption('revoked');
  await expect(added).toContainText('Revoked');
  await expect(added.getByRole('button')).toHaveCount(0);
  await main.getByLabel('Show').selectOption('expired');
  await expect(main.getByRole('listitem').filter({ hasText: 'old-charts' })).toContainText('Ended');
});

test('keeps inputs tied to a pending license check and retries with the saved policy', async ({
  page,
  desk,
}) => {
  await desk.owner`
    insert into license_policies (
      scope_kind, scope_target, distribution_context, permissive_action, weak_copyleft_action,
      strong_copyleft_action, network_copyleft_action, prohibited_action, unknown_action)
    values ('org', '*', 'saas_internal', 'allow', 'allow', 'deny', 'deny', 'deny', 'warn')`;
  await page.goto(desk.origin + '/licenses');
  await button(page, 'Check a license').click();
  const license = page.getByLabel('License', { exact: true });
  const context = page.getByLabel('How the software is used');
  const result = page.getByRole('region', { name: 'Result' });
  await license.fill('   ');
  await expect(button(page, 'Check')).toBeDisabled();
  await license.fill('MIT');
  await holdCheck(page, ['License', 'Package (optional)', 'Repository (optional)']);
  await expect(result.getByRole('heading', { name: 'Allowed' })).toBeVisible();
  await license.fill('GPL-3.0-only');
  await expect(result).toHaveCount(0);
  await page.route(path('evaluate_sbom'), (route) => route.abort(), { times: 1 });
  await button(page, 'Check').click();
  await expect(page.getByRole('alert')).toBeVisible();
  await expect(license).toHaveValue('GPL-3.0-only');
  await expect(license).toBeEnabled();
  await expect(result).toHaveCount(0);
  await button(page, 'Check').click();
  await expect(result.getByRole('heading', { name: 'Denied' })).toBeVisible();
  await context.selectOption('saas_internal');
  await expect(result).toHaveCount(0);
  await button(page, 'Check').click();
  await expect(result.getByRole('heading', { name: 'Allowed' })).toBeVisible();
  await page.reload();
  await button(page, 'Check a license').click();
  await expect(context).toHaveValue('');
  await license.fill('GPL-3.0-only');
  await button(page, 'Check').click();
  await expect(result.getByRole('heading', { name: 'Denied' })).toBeVisible();
  const release = Promise.withResolvers<void>();
  const target = path('evaluate_sbom');
  await page.route(
    target,
    async (route) => {
      await release.promise;
      await route.continue();
    },
    { times: 1 }
  );
  try {
    const loading = page.waitForRequest(target);
    await button(page, 'Check').click();
    await loading;
    await button(page, 'Policies').click();
    await button(page, 'Check a license').click();
    const response = page.waitForResponse(target);
    release.resolve();
    await response;
    await expect(license).toHaveValue('');
    await expect(result).toHaveCount(0);
  } finally {
    release.resolve();
  }
});

test('checks one license and a stored SBOM, and never calls a partial one allowed', async ({
  page,
  desk,
}) => {
  const [repo] = await desk.owner<{ id: string }[]>`insert into repos(name,url,branches)
    values('acme/shop','https://github.com/acme/shop.git',array['main']) returning id`;
  if (!repo) throw new Error('Repo fixture failed');
  const component = (name: string, license: string | null) => ({
    type: 'library',
    name,
    version: '1.0.0',
    purl: `pkg:npm/${name}@1.0.0`,
    ...(license === null ? {} : { licenses: [{ license: { id: license } }] }),
  });
  const snapshot = (branch: string, count: number, components: object[]) =>
    desk.owner`insert into sbom_snapshots
      (repo_id,branch,commit_sha,format,generator,generator_version,digest_sha256,component_count,
       license_summary,vuln_summary,document)
      values(${repo.id},${branch},${'a'.repeat(40)},'cyclonedx_1_7','syft','1.58.0',
       ${'1'.repeat(64)},${count},'{}'::jsonb,'{}'::jsonb,
       ${desk.owner.json({ bomFormat: 'CycloneDX', specVersion: '1.7', components })})`;
  await snapshot('main', 3, [
    component('plain', 'MIT'),
    component('viral', 'GPL-3.0-only'),
    component('files', 'MPL-2.0'),
  ]);
  await snapshot('partial', 40, [component('plain', 'MIT')]);
  const main = page.getByRole('main');
  const result = main.getByRole('region', { name: 'Result' });
  await page.goto(desk.origin + '/licenses');
  await button(page, 'Check a license').click();
  await expect(button(page, 'Check')).toBeDisabled();
  await main.getByLabel('License', { exact: true }).fill('MIT');
  await button(page, 'Check').click();
  await expect(result.getByRole('heading', { name: 'Allowed' })).toBeVisible();
  await main.getByLabel('License', { exact: true }).fill('AGPL-3.0-only');
  await expect(result).toHaveCount(0);
  await button(page, 'Check').click();
  await expect(result.getByRole('heading', { name: 'Denied' })).toBeVisible();
  await expect(result).toContainText('Network copyleft');

  await main.getByLabel('What to check').selectOption('sbom');
  const choice = main.getByLabel('SBOM', { exact: true });
  await expect(choice.getByRole('option')).toHaveCount(3);
  const pick = async (branch: string) => {
    const option = choice.getByRole('option', { name: new RegExp(`acme/shop, ${branch},`) });
    await choice.selectOption(await option.getAttribute('value'));
    if (branch === 'main') await holdCheck(page, ['SBOM']);
    else await button(page, 'Check').click();
  };
  await pick('main');
  await expect(result.getByRole('heading', { name: 'Denied' })).toBeVisible();
  await expect(result.getByRole('row').filter({ hasText: 'viral' })).toContainText(
    'Policy for strong copyleft'
  );
  await expect(result.getByRole('row').filter({ hasText: 'files' })).toContainText('Needs review');
  await checkPage(page, 'check-denied');
  await main.getByLabel('How the software is used').selectOption('internal_only');
  await button(page, 'Check').click();
  await expect(result.getByRole('heading', { name: 'Allowed' })).toBeVisible();
  await pick('partial');
  await expect(result.getByRole('heading', { name: 'Incomplete, not a pass' })).toBeVisible();
  await expect(result).toContainText('does not hold every package');
  await checkPage(page, 'check-partial');
});

test('keeps the form after a failed save and is read-only for a member', async ({ page, desk }) => {
  const dialog = page.getByRole('dialog');
  await page.goto(desk.origin + '/licenses');
  await button(page, 'New policy').click();
  await dialog.getByLabel('Notes (optional)').fill('Keep this text');
  await page.route(path('policy_upsert'), (route) => route.abort());
  await button(page, 'Save policy').click();
  await expect(dialog.getByRole('alert')).toBeVisible();
  await expect(dialog.getByLabel('Notes (optional)')).toHaveValue('Keep this text');
  await page.unroute(path('policy_upsert'));
  await button(page, 'Save policy').click();
  await expect(dialog).toBeHidden();

  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.reload();
  await expect(page.getByText('Only administrators can change them.')).toBeVisible();
  await expect(page.getByRole('main').getByRole('heading', { name: 'Organization' })).toBeVisible();
  await expect(button(page, 'New policy')).toHaveCount(0);
  await expect(page.getByRole('button', { name: /^Edit the policy/ })).toHaveCount(0);
  await button(page, 'Ignore rules').click();
  await expect(page.getByText('No rules yet.')).toBeVisible();
  await expect(button(page, 'New rule')).toHaveCount(0);
  await button(page, 'Check a license').click();
  await page.getByLabel('License', { exact: true }).fill('MIT');
  await button(page, 'Check').click();
  await expect(page.getByRole('region', { name: 'Result' })).toContainText('Allowed');
});

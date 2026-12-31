// Focused end-to-end verification of Rundown v2 and all new platform parity screens across
// desktop, tablet and phone viewports against the isolated local PostgreSQL instance.
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import AxeBuilder from '@axe-core/playwright';
import { computeFindingEvidenceHash } from '@panoptes/capabilities';
import type { Page } from '@playwright/test';
import { expect, test } from './desk.js';

const encKeyDir = mkdtempSync(path.join(tmpdir(), 'panoptes-e2e-model-key-'));
const encKeyFile = path.join(encKeyDir, 'master.key');
writeFileSync(encKeyFile, randomBytes(32).toString('hex') + '\n', { mode: 0o600 });
const prevEncKeyFile = process.env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE;
process.env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE = encKeyFile;
test.afterAll(() => {
  if (prevEncKeyFile === undefined) delete process.env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE;
  else process.env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE = prevEncKeyFile;
  rmSync(encKeyDir, { recursive: true, force: true });
});

const heading = (page: Page, name: string) =>
  page.getByRole('heading', { level: 1, name, exact: true });
const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true });
const fits = async (page: Page) =>
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
  ).toBeLessThanOrEqual(1);
const docked = (page: Page) => (page.viewportSize()?.width ?? 0) >= 1280;

async function expectNoAxeViolations(page: Page, label: string) {
  await page.evaluate(async () => {
    window.scrollTo(0, 0);
    await Promise.all(document.getAnimations().map((a) => a.finished.catch(() => {})));
  });
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  const problems = results.violations.map((r) => ({
    rule: r.id,
    affected: r.nodes.length,
    first: r.nodes[0]?.target,
    reason: r.nodes[0]?.failureSummary,
  }));
  expect(problems, label).toEqual([]);
}

test('Rundown v2 shows KEV, stepped attack path diagram, top-bar spend meter and links to Attack paths', async ({
  page,
  desk,
}) => {
  const [repo] = await desk.owner<{ id: string }[]>`
    insert into repos(name,url,branches)
    values('acme/app','https://github.com/acme/app.git',array['main'])
    returning id`;
  const [asset] = await desk.owner<{ id: string }[]>`
    insert into assets(key,kind,name)
    values('repo:acme/app','repo','acme/app')
    returning id`;
  if (!repo || !asset) throw new Error('Repo fixture failed');

  const [finding] = await desk.owner<{ id: string }[]>`
    insert into findings(asset_id,fingerprint,source,rule_id,severity,title,status,first_seen_at,last_seen_at)
    values(${asset.id},'fp-rv2-1','posture','panoptes:supabase-verify-jwt-off','high',
           'verify-share skips JWT verification','open',now()-interval '1 day',now())
    returning id`;
  const [kevItem] = await desk.owner<{ id: string }[]>`
    insert into intel_items(key,identifiers,title,exploited,exploit_available,severity,review_state)
    values('GHSA-rv2-kev','["CVE-2026-9001"]'::jsonb,'Exploited auth middleware flaw',true,true,'high','matched')
    returning id`;
  if (!finding || !kevItem) throw new Error('Finding/intel fixture failed');
  await desk.owner`
    insert into intel_matches(repo_id,intel_item_id,ecosystem,package,state,finding_id)
    values(${repo.id},${kevItem.id},'npm','edge-auth','open',${finding.id})`;

  const [entryNode] = await desk.owner<{ id: string }[]>`
    insert into graph_nodes(kind,key,label,source,natural_key,repo,branch)
    values('entry','acme/app|main|entry:anonymous','An anonymous visitor','code',
           'acme/app|entry:anonymous','acme/app','main') returning id`;
  const [fnNode] = await desk.owner<{ id: string }[]>`
    insert into graph_nodes(kind,key,label,source,natural_key,repo,branch)
    values('edge_function','acme/app|main|edge_function:verify-share','verify-share','code',
           'acme/app|edge_function:verify-share','acme/app','main') returning id`;
  const [tableNode] = await desk.owner<{ id: string }[]>`
    insert into graph_nodes(kind,key,label,source,natural_key,repo,branch)
    values('table','acme/app|main|table:public.billing_accounts','public.billing_accounts','code',
           'acme/app|table:public.billing_accounts','acme/app','main') returning id`;
  if (!entryNode || !fnNode || !tableNode) throw new Error('Graph fixture failed');

  await desk.owner`
    insert into graph_edges(kind,from_node,to_node,source,repo,branch,evidence,strength)
    values
      ('may_call',${entryNode.id},${fnNode.id},'code','acme/app','main','{"path":"supabase/config.toml"}'::jsonb,1),
      ('may_write',${fnNode.id},${tableNode.id},'code','acme/app','main','{"path":"supabase/functions/verify-share/index.ts"}'::jsonb,1)`;

  const steps = [
    {
      kind: 'may_call',
      from: 'entry:anonymous',
      to: 'edge_function:verify-share',
      from_id: entryNode.id,
      to_id: fnNode.id,
      text: 'Anonymous visitor calls verify-share without JWT.',
      finding_ids: [finding.id],
    },
    {
      kind: 'may_write',
      from: 'edge_function:verify-share',
      to: 'table:public.billing_accounts',
      from_id: fnNode.id,
      to_id: tableNode.id,
      text: 'verify-share writes public.billing_accounts via service role.',
      finding_ids: [],
    },
    { kind: 'target', from: null, to: 'table:public.billing_accounts', finding_ids: [] },
  ];
  await desk.owner`
    insert into chains(key,entry_node,target_node,path,score,status,repo,branch,kind,rule,severity,
                       title,steps,first_seen_at,last_seen_at,live_state)
    values('acme/app|main|path|verify-share',${entryNode.id},${tableNode.id},'[]'::jsonb,9.0,'open',
           'acme/app','main','combination','jwt-off-service-role-target','critical',
           'Anonymous visitor writes public.billing_accounts via verify-share',${desk.owner.json(steps)}::jsonb,
           now()-interval '2 hours',now(),'confirmed')`;

  await page.goto(desk.origin);
  await expect(heading(page, 'Rundown')).toBeVisible();
  const row = page.locator('.rundown-row').first();
  await expect(row).toContainText('verify-share skips JWT verification');
  await expect(row).toContainText('KEV');
  await expect(row).toContainText('An anonymous visitor');
  await expect(row).toContainText('public.billing_accounts');
  await fits(page);

  if ((page.viewportSize()?.width ?? 0) >= 720) {
    await expect(page.getByRole('banner').getByRole('link', { name: 'AI Off' })).toBeVisible();
  }

  if (docked(page)) {
    const inspector = page.getByRole('complementary', { name: 'Issue 1 details' });
    await expect(inspector.getByLabel('Stepped attack path')).toContainText('verify-share');
    await expect(inspector.getByLabel('Stepped attack path')).toContainText(
      'public.billing_accounts'
    );
    await inspector.getByRole('link', { name: 'Explore' }).click();
  } else {
    await row.click();
    const sheet = page.getByRole('dialog', { name: 'Issue details' });
    await expect(sheet.getByLabel('Stepped attack path')).toContainText('verify-share');
    await sheet.getByRole('link', { name: 'Explore' }).click();
  }

  // Lands on Attack paths with stepped diagram and working triage + Graph explorer.
  await expect(heading(page, 'Attack paths')).toBeVisible();
  await expect(page.getByLabel('Stepped attack path')).toContainText('public.billing_accounts');
  await page.getByLabel('Triage rationale').fill('Mitigated by temporary edge block');
  await button(page, 'Accept risk').click();
  await expect(page.getByRole('status').filter({ hasText: 'accepted risk' })).toBeVisible();

  await button(page, 'Graph explorer').click();
  const nodeRows = page.locator('tr.parity-row-clickable');
  await expect(nodeRows.first()).toBeVisible();
  // Verify keyboard navigation on master-detail Graph Explorer table (WCAG 2.1.1).
  await nodeRows.first().focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('heading', { name: 'Node neighborhood' })).toBeVisible();
  if ((await nodeRows.count()) > 1) {
    await nodeRows.first().focus();
    await page.keyboard.press('ArrowDown');
    await expect(nodeRows.nth(1)).toBeFocused();
    await page.keyboard.press(' ');
    await expect(nodeRows.nth(1)).toHaveAttribute('aria-selected', 'true');
  }
  await expectNoAxeViolations(page, 'attack-paths-graph-populated');
  await fits(page);
});

test('Models & budget updates top-bar spend meter without double-counting, confirms Remove key, and Plain-language Search syncs Cmd+K', async ({
  page,
  desk,
}) => {
  const [asset] = await desk.owner<{ id: string }[]>`
    insert into assets(key,kind,name) values('repo:acme/web','repo','acme/web')
    returning id`;
  if (!asset) throw new Error('Asset fixture failed');
  await desk.owner`
    insert into findings(asset_id,fingerprint,source,rule_id,severity,title,status,first_seen_at,last_seen_at)
    values(${asset.id},'fp-search-1','scanner','opengrep:sql-inj','critical',
           'Unsanitized filter parameter in checkout query','open',now()-interval '10 days',now())`;

  // Seed a $20 in-flight reservation in model_calls to prove spend is never double-counted.
  await desk.owner`
    insert into model_calls(profile,purpose,router,requested_models,state,reserved_micros,actor_kind,reserved_at)
    values('search','search:test','auto',array['anthropic/claude-sonnet-4'],'reserved',20000000,'system',now())`;

  // Plain-language search (runs cleanly in deterministic Fallback mode when models is off).
  await page.goto(desk.origin + '/search');
  await expect(heading(page, 'Search')).toBeVisible();
  await page.getByLabel('Ask in plain language').fill('critical open checkout findings');
  await button(page, 'Search').click();
  await expect(page.getByText('Fallback', { exact: true }).first()).toBeVisible();
  await expect(page.getByText('Structured filter plan')).toBeVisible();
  await expect(
    page.getByRole('link', { name: /Unsanitized filter parameter in checkout query/ })
  ).toBeVisible();

  // Cmd+K -> Ask in plain language while already on /search syncs the new query text.
  await page.keyboard.press(process.platform === 'darwin' ? 'Meta+k' : 'Control+k');
  const finder = page.getByRole('dialog', { name: 'Find a page' });
  await expect(finder).toBeVisible();
  await finder.getByLabel('Filter pages').fill('open high severity cases');
  await finder.getByRole('link', { name: 'Ask in plain language' }).click();
  await expect(finder).toBeHidden();
  await expect(page.getByLabel('Ask in plain language')).toHaveValue('open high severity cases');
  await fits(page);

  // Settings -> Models & budget: save, rotate, and confirm-remove encrypted OpenRouter key;
  // enable models, set $50 monthly cap, verify $20 reserved is shown as $20.00 / $50 (never $40.00).
  await page.goto(desk.origin + '/models');
  await expect(heading(page, 'Models & budget')).toBeVisible();
  await expect(page.getByText('Not configured')).toBeVisible();

  const firstKey = ['sk', 'or', 'v1', '0123456789abcdef'.repeat(4)].join('-');
  const rotatedKey = ['sk', 'or', 'v1', 'fedcba9876543210'.repeat(4)].join('-');

  await page.getByLabel('OpenRouter API key', { exact: true }).fill(firstKey);
  await button(page, 'Save key').click();
  await expect(page.getByRole('status').filter({ hasText: 'sk-or-v1-...cdef' })).toBeVisible();
  await expect(page.getByText('Configured via UI: sk-or-v1-...cdef')).toBeVisible();

  // Rotate key and verify masked suffix updates and persists across reload.
  await page.getByLabel('Rotate OpenRouter API key', { exact: true }).fill(rotatedKey);
  await button(page, 'Save key').click();
  await expect(page.getByRole('status').filter({ hasText: 'sk-or-v1-...3210' })).toBeVisible();
  await expect(page.getByText('Configured via UI: sk-or-v1-...3210')).toBeVisible();

  await page.getByLabel('Enable server AI models').check();
  await page.getByLabel('Monthly cap (USD, <= $100)').fill('50');
  await page.getByLabel('Daily cap (USD)').fill('25');
  await page.getByLabel('Router mode for investigation').selectOption('auto');
  await button(page, 'Save model settings').click();
  await expect(page.getByRole('status').filter({ hasText: 'saved' })).toBeVisible();
  // $20.00 reserved must be displayed as $20.00 / $50 (40%), NOT double-counted as $40.00 / $50!
  await expect(page.getByRole('main').getByText('$20.00 / $50')).toBeVisible();
  await expect(page.getByRole('main').getByText('$20.00 reserved')).toBeVisible();
  if ((page.viewportSize()?.width ?? 0) >= 720) {
    await expect(
      page.getByRole('banner').getByRole('link', { name: '$20.00 / $50' })
    ).toBeVisible();
  }
  await page.reload();
  await expect(page.getByText('Configured via UI: sk-or-v1-...3210')).toBeVisible();
  await expect(page.getByLabel('Enable server AI models')).toBeChecked();
  await expect(page.getByLabel('Router mode for investigation')).toHaveValue('auto');

  // Disabling server AI models allows $0 caps cleanly.
  await page.getByLabel('Enable server AI models').uncheck();
  await page.getByLabel('Monthly cap (USD, <= $100)').fill('0');
  await page.getByLabel('Daily cap (USD)').fill('0');
  await button(page, 'Save model settings').click();
  await expect(page.getByRole('status').filter({ hasText: 'saved' })).toBeVisible();

  // Remove key opens confirmation dialog; Cancel keeps the key, Confirm removes it.
  await button(page, 'Remove key').click();
  const removeDialog = page.getByRole('dialog', { name: 'Remove OpenRouter API key' });
  await expect(removeDialog).toBeVisible();
  await removeDialog.getByRole('button', { name: 'Cancel', exact: true }).click();
  await expect(removeDialog).toBeHidden();
  await expect(page.getByText('Configured via UI: sk-or-v1-...3210')).toBeVisible();

  await button(page, 'Remove key').click();
  await expect(removeDialog).toBeVisible();
  await removeDialog.getByRole('button', { name: 'Remove key', exact: true }).click();
  await expect(removeDialog).toBeHidden();
  await expect(page.getByRole('status').filter({ hasText: 'removed' })).toBeVisible();
  await expect(page.getByText('Not configured')).toBeVisible();
  await expectNoAxeViolations(page, 'models-screen');
  await fits(page);
});

test('Repositories/Scans, modal error handling, Deep Audit diff mode, CIEM/DSPM and Framework Coverage work end-to-end', async ({
  page,
  desk,
}) => {
  // Repositories & scans: verify server error renders INSIDE Add repository dialog on invalid URL.
  await page.goto(desk.origin + '/repositories');
  await expect(heading(page, 'Repositories & scans')).toBeVisible();
  await button(page, 'Add repository').click();
  const addDialog = page.getByRole('dialog', { name: 'Add watched repository' });
  await addDialog.getByLabel('Repository name').fill('acme/demo');
  await addDialog.getByLabel('Clone URL').fill('http://insecure.invalid/repo.git');
  await addDialog.getByRole('button', { name: 'Add repository', exact: true }).click();
  await expect(addDialog.getByRole('alert')).toBeVisible();
  await expect(addDialog).toBeVisible();

  // Fix URL and save cleanly.
  await addDialog.getByLabel('Clone URL').fill('https://github.com/acme/demo.git');
  await addDialog.getByRole('button', { name: 'Add repository', exact: true }).click();
  await expect(addDialog).toBeHidden();
  await expect(page.getByText('acme/demo').first()).toBeVisible();

  // Scans queue: desk-wide kind disables repo select; launching queues job; keyboard opens detail.
  await button(page, 'Scans queue').click();
  await page.getByLabel('Scan kind').selectOption('addresses');
  await expect(page.getByLabel('Repository (optional)')).toBeDisabled();
  await page.getByLabel('Scan kind').selectOption('inventory');
  await expect(page.getByLabel('Repository (optional)')).toBeEnabled();
  await button(page, 'Launch scan').click();
  await expect(page.getByRole('status').filter({ hasText: /Queued \d+ scan/ })).toBeVisible();
  const scanRow = page.locator('tr.parity-row-clickable').first();
  await expect(scanRow).toBeVisible();
  await scanRow.focus();
  await page.keyboard.press('Enter');
  await expect(scanRow).toHaveAttribute('aria-selected', 'true');
  await expectNoAxeViolations(page, 'repositories-scans');
  await fits(page);

  // Seed inventory + deep audit run/finding to verify planner, diff mode option & keyboard runs table.
  const [repo] = await desk.owner<{ id: string }[]>`
    select id from repos where name='acme/demo'`;
  if (!repo) throw new Error('Repo not found');
  await desk.owner`
    insert into inventory_items(repo_id,branch,commit_sha,ecosystem,kind,package,version,source_path)
    values(${repo.id},'main','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','npm','dependency',
           'express','4.19.0','apps/api/package.json')`;
  await page.goto(desk.origin + '/deep-audit');
  await expect(heading(page, 'Deep audit')).toBeVisible();
  await button(page, 'Dry-run planner & launch').click();
  await page.getByLabel('Repository').fill('acme/demo');
  await button(page, 'Preview dry-run plan').click();
  await expect(page.getByRole('heading', { name: /Plan preview: acme\/demo/ })).toBeVisible();
  // Verify diff mode exposes Base branch and PR # fields.
  await page.getByLabel('Audit mode').selectOption('diff');
  await expect(page.getByLabel('Base branch')).toBeVisible();
  await expect(page.getByLabel('PR # (optional)')).toBeVisible();
  await expectNoAxeViolations(page, 'deep-audit-plan');
  await fits(page);

  // Access & data (CIEM + DSPM manual classification).
  const [snap] = await desk.owner<{ id: string }[]>`
    insert into ciem_snapshots(repo_id,branch,source) values(${repo.id},'main','repo_sql') returning id`;
  if (!snap) throw new Error('CIEM snapshot failed');
  await desk.owner`
    insert into ciem_access_entries(snapshot_id,repo_id,branch,principal,principal_kind,
      resource_kind,resource_name,privilege,overly_permissive,risk_reason)
    values(${snap.id},${repo.id},'main','anon','role','table','public.invoices',
           'public_access',true,'RLS disabled on financial table')`;
  await page.goto(desk.origin + '/access-data');
  await expect(heading(page, 'Access & data')).toBeVisible();
  await expect(page.getByText('public.invoices')).toBeVisible();
  await button(page, 'Classify data').click();
  await page.getByLabel('Resource key').fill('public.customer_emails');
  await page.getByLabel('Classification rationale').fill('Stores user email addresses');
  await button(page, 'Save classification').click();
  await button(page, 'Data sensitivity (DSPM)').click();
  await expect(page.getByText('public.customer_emails', { exact: true })).toBeVisible();
  await fits(page);

  // Controls -> Framework coverage (SOC 2 / ISO 27001 / OWASP ASVS / CIS + mapping_set).
  await page.goto(desk.origin + '/controls');
  await expect(heading(page, 'Control evidence')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Framework coverage' })).toBeVisible();
  await page
    .getByRole('group', { name: 'Compliance frameworks' })
    .getByRole('button', { name: /ISO 27001/ })
    .click();
  await button(page, 'Add mapping').click();
  await page.getByLabel('Control ID', { exact: true }).fill('A.8.24');
  await page.getByLabel('Control title', { exact: true }).fill('Use of cryptography');
  await page.getByLabel('Rule prefix', { exact: true }).fill('surface:tls-');
  await button(page, 'Save mapping').click();
  await expect(page.getByText('A.8.24', { exact: true })).toBeVisible();
  await fits(page);
});

test('Domains, Images, Pulls, Advisories, AI posture and Hosted drift satisfy keyboard, status honesty and accessibility checks', async ({
  page,
  desk,
}) => {
  const [repo] = await desk.owner<{ id: string }[]>`
    insert into repos(name,url,branches)
    values('acme/platform','https://github.com/acme/platform.git',array['main'])
    returning id`;
  const [asset] = await desk.owner<{ id: string }[]>`
    insert into assets(key,kind,name)
    values('repo:acme/platform','repo','acme/platform')
    returning id`;
  if (!repo || !asset) throw new Error('Platform repo fixture failed');

  // 1. Domains & discovered hosts (add domain + dismiss host via modal).
  await desk.owner`
    insert into discovered_hosts(name,parent,sources,first_seen_at,last_seen_at,resolution)
    values('staging-preview.example.com','acme.example','["ct_log"]'::jsonb,now(),now(),'resolves')`;
  await page.goto(desk.origin + '/domains');
  await expect(heading(page, 'Domains & hosts')).toBeVisible();
  await page.getByLabel('Add watched domain').fill('demo.example.com');
  await button(page, 'Add domain').click();
  await expect(page.getByText('demo.example.com').first()).toBeVisible();
  await page.getByRole('button', { name: /Discovered hosts/ }).click();
  await expect(page.getByText('staging-preview.example.com')).toBeVisible();
  await button(page, 'Dismiss').click();
  const dismissDialog = page.getByRole('dialog', { name: 'Dismiss discovered host' });
  await dismissDialog.getByLabel('Reason').fill('Temporary staging preview host');
  await dismissDialog.getByRole('button', { name: 'Dismiss host', exact: true }).click();
  await expect(dismissDialog).toBeHidden();
  await expect(
    page.getByRole('status').filter({ hasText: 'Dismissed staging-preview.example.com.' })
  ).toBeVisible();
  await expect(page.getByText('Dismissed', { exact: true })).toBeVisible();
  await expectNoAxeViolations(page, 'domains-screen');
  await fits(page);

  // 2. Images: digest_outcome = 'not_run' MUST NOT render green Read or 0 packages.
  const digestOk = 'sha256:' + 'a'.repeat(64);
  const digestNotRun = 'sha256:' + 'b'.repeat(64);
  await desk.owner`
    insert into image_digests(digest,reference,read_at,outcome,not_run_class,os_id,os_version,layers,packages)
    values
      (${digestOk},'node:24-slim',now(),'ok',null,'debian','12',4,'[{"name":"openssl"}]'::jsonb),
      (${digestNotRun},'private.registry.test/app:1',now(),'not_run','needs_login',null,null,null,'[]'::jsonb)`;
  await desk.owner`
    insert into image_refs(reference,checked_at,outcome,not_run_class,digest)
    values
      ('node:24-slim',now(),'ok',null,${digestOk}),
      ('private.registry.test/app:1',now(),'ok',null,${digestNotRun})`;
  await page.goto(desk.origin + '/images');
  await expect(heading(page, 'Images')).toBeVisible();
  const okRow = page.locator('tbody tr', { hasText: 'node:24-slim' });
  const failRow = page.locator('tbody tr', { hasText: 'private.registry.test/app:1' });
  await expect(okRow).toContainText('Read');
  await expect(okRow).toContainText('1 packages');
  await expect(failRow).toContainText('Not run');
  await expect(failRow).toContainText('Needs login');
  await expect(failRow).toContainText('Not read');
  await expect(failRow).not.toContainText('0 packages');
  await expectNoAxeViolations(page, 'images-screen');
  await fits(page);

  // 3. Pull requests: keyboard selection between two PR rows updates details panel.
  await desk.owner`
    insert into pull_requests(repo_id,number,title,author,base_ref,head_ref,head_sha,state,opened_at,updated_at,seen_at)
    values
      (${repo.id},101,'Tighten CORS policy','alice','main','fix/cors','11111111','open',now(),now(),now()),
      (${repo.id},102,'Update billing webhook','bob','main','feat/webhook','22222222','open',now()-interval '1 hour',now()-interval '1 hour',now())`;
  await page.goto(desk.origin + '/pulls');
  await expect(heading(page, 'Pull requests')).toBeVisible();
  const prRows = page.locator('tr.parity-row-clickable');
  await expect(prRows).toHaveCount(2);
  await prRows.first().focus();
  await page.keyboard.press('ArrowDown');
  await expect(prRows.nth(1)).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(prRows.nth(1)).toHaveAttribute('aria-selected', 'true');
  await expect(page.getByRole('complementary', { name: 'Pull request details' })).toContainText(
    'Update billing webhook'
  );
  await expectNoAxeViolations(page, 'pulls-screen');
  await fits(page);

  // 4. Advisories & supply: keyboard selection + accurate supply flagged label.
  const [adv1] = await desk.owner<{ id: string }[]>`
    insert into intel_items(key,identifiers,title,exploited,exploit_available,severity,review_state)
    values('GHSA-test-0001','["CVE-2026-1001"]'::jsonb,'First test advisory',true,true,'critical','matched')
    returning id`;
  const [adv2] = await desk.owner<{ id: string }[]>`
    insert into intel_items(key,identifiers,title,exploited,exploit_available,severity,review_state)
    values('GHSA-test-0002','["CVE-2026-1002"]'::jsonb,'Second test advisory',false,false,'high','matched')
    returning id`;
  if (!adv1 || !adv2) throw new Error('Advisory fixture failed');
  await desk.owner`
    insert into intel_matches(repo_id,intel_item_id,ecosystem,package,state)
    values
      (${repo.id},${adv1.id},'npm','pkg-one','open'),
      (${repo.id},${adv2.id},'npm','pkg-two','open')`;
  await desk.owner`
    insert into registry_versions(ecosystem,package,version,checked_at,outcome,yanked)
    values('npm','left-pad-demo','1.0.0',now(),'ok',true)`;
  await page.goto(desk.origin + '/advisories');
  await expect(heading(page, 'Advisories & supply')).toBeVisible();
  const advRows = page.locator('tr.parity-row-clickable');
  await expect(advRows).toHaveCount(2);
  await advRows.first().focus();
  await page.keyboard.press('ArrowDown');
  await expect(advRows.nth(1)).toBeFocused();
  await page.keyboard.press(' ');
  await expect(advRows.nth(1)).toHaveAttribute('aria-selected', 'true');
  await expectNoAxeViolations(page, 'advisories-screen');
  await button(page, 'Supply chain registry').click();
  await expect(page.getByText('Flagged only (yanked, deprecated, removed)')).toBeVisible();
  await expect(page.getByText('left-pad-demo')).toBeVisible();
  await fits(page);

  // 5. AI posture screen renders AI findings + MCP tools posture with zero axe violations.
  await desk.owner`
    update repos set ai_state = jsonb_build_object(
      'main',
      jsonb_build_object(
        'commit', '3333333333333333333333333333333333333333',
        'scanned_at', to_char(now() at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
        'complete', true,
        'projects', '[]'::jsonb,
        'mcp_tools', jsonb_build_array(
          jsonb_build_object(
            'name', jsonb_build_object('untrusted', true, 'text', 'create_schedule_item'),
            'server', jsonb_build_object('untrusted', true, 'text', 'acme-mcp'),
            'access', 'write',
            'path', jsonb_build_object('untrusted', true, 'text', 'packages/mcp/src/tools.ts'),
            'line', 42,
            'has_additional_properties_false', true,
            'has_confirmation_guard', false
          )
        )
      )
    )
    where id = ${repo.id}`;
  await desk.owner`
    insert into findings(asset_id,fingerprint,source,rule_id,severity,title,status,first_seen_at,last_seen_at)
    values(${asset.id},'fp-ai-1','posture','panoptes:ai-write-tool-unverified','high',
           'Unchecked write tool on agent endpoint','open',now(),now())`;
  await page.goto(desk.origin + '/ai-posture');
  await expect(heading(page, 'AI posture')).toBeVisible();
  await expect(page.getByText('Unchecked write tool on agent endpoint')).toBeVisible();
  await expect(page.getByRole('heading', { name: /MCP tools & agent CLI posture/ })).toBeVisible();
  await expect(page.getByText('create_schedule_item')).toBeVisible();
  await expectNoAxeViolations(page, 'ai-posture-screen');
  await fits(page);

  // 6. Hosted drift & sources: desktop release feeds, multi-env monitor sources + grouped views.
  await desk.owner`
    insert into activity_sources(source,label,configured,catalog_repo,catalog_branch,catalog_run_at,
      catalog_outcome,catalog_error_class,catalog_counts)
    values
      ('monitor-staging','staging',true,'acme/platform','staging',now(),
       'failed','auth_failed','{"tables":12}'::jsonb),
      ('monitor-production','production',true,'acme/platform','main',now(),
       'read',null,'{"tables":14}'::jsonb)`;
  await desk.owner`
    insert into activity_views(source,view,last_collected_at,rows_read_last,rows_read_total,initialised)
    values('monitor-production','share_lookup_events',now(),5,42,true)`;
  await desk.owner`
    insert into events(ingest_key,source,at,action,actor_kind,outcome)
    values('evt-otel-1','otlp.checkout-api',now(),'sign_in','user','success')`;
  // Seed desktop release feeds + a rollback & manifest failure snapshot on acme-studio so rollback
  // visibility (Live version vs Expected) and honest failure pills render on /hosted-drift.
  await desk.owner`
    insert into desktop_release_feeds (app_key, repo_name, tag_prefix, feed_base_url, manifest_files, last_version, last_status, last_checked_at)
    values
      (
        'acme-console',
        'acme/platform',
        'acme-console-v',
        'https://downloads.example.com/acme-console/latest',
        array['latest-arm64-mac.yml', 'latest-x64-mac.yml', 'latest-x64.yml'],
        null,
        'not_run',
        null
      ),
      (
        'acme-studio',
        'acme/platform',
        'acme-studio-v',
        'https://downloads.example.com/acme-studio/latest',
        array['latest-mac.yml', 'latest.yml'],
        '1.5.0',
        'drifted',
        now()
      )`;
  await desk.owner`
    insert into desktop_release_checks (feed_id, checked_at, status, live_version, github_release_tag, diffs, observed)
    select id, now(), 'drifted', '1.4.0', 'acme-studio-v1.4.0',
           '[{"rule":"supply:desktop_feed_rollback","message":"Version rolled back"}]'::jsonb,
           ${desk.owner.json({
             github_release: { status: 'ok', tag: 'acme-studio-v1.4.0' },
             manifests: {
               'latest-mac.yml': {
                 status: 'missing',
                 files: [],
               },
               'latest.yml': {
                 status: 'drifted',
                 version: '1.4.0',
                 github_manifest: 'matched',
                 files: [{ url: 'AcmeStudio-1.4.0.exe', sha512_present: true }],
               },
             },
           })}
    from desktop_release_feeds
    where app_key = 'acme-studio'`;
  await page.goto(desk.origin + '/hosted-drift');
  await expect(heading(page, 'Hosted drift & sources')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Desktop release feeds' })).toBeVisible();
  await expect(page.getByText('acme-console', { exact: true })).toBeVisible();
  await expect(page.getByText('acme-studio', { exact: true })).toBeVisible();
  await expect(page.getByText('1.4.0', { exact: true })).toBeVisible();
  await expect(page.getByText(/Expected:\s*1\.5\.0/)).toBeVisible();
  await expect(page.getByText('Missing', { exact: true })).toBeVisible();
  await expect(page.getByText('Hygiene drift', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Check now (acme-console)' }).click();
  await expect(page.getByRole('status').filter({ hasText: /acme-console/ })).toBeVisible();
  await button(page, 'Set baseline').click();
  const baselineDialog = page.getByRole('dialog', { name: 'Set hosted configuration baseline' });
  await baselineDialog.getByLabel('Target key').fill('ops-site-headers');
  await baselineDialog.getByRole('button', { name: 'Save baseline', exact: true }).click();
  await expect(baselineDialog).toBeHidden();
  await expect(
    page.getByRole('status').filter({ hasText: 'Saved baseline ops-site-headers.' })
  ).toBeVisible();
  await expect(page.getByText('ops-site-headers', { exact: true })).toBeVisible();

  await button(page, 'Activity sources & live catalog').click();
  await expect(page.getByText('monitor-staging')).toBeVisible();
  await expect(page.getByText('monitor-production')).toBeVisible();
  await expect(page.getByText(/Catalog read error: Auth failed/)).toBeVisible();
  await expect(page.getByText('tables: 12')).toBeVisible();
  await expect(page.getByText('Catalog (2)').first()).toBeVisible();
  await expect(page.getByText('Shares (1)').first()).toBeVisible();
  await expect(page.getByText('checkout-api')).toBeVisible();
  await expectNoAxeViolations(page, 'hosted-drift-screen');
  await fits(page);
});

test('Round 3 suppressions, deployment pills, advisory remediation brief, target alerts and 39 detections work end-to-end', async ({
  page,
  desk,
}) => {
  const [repo] = await desk.owner<{ id: string }[]>`
    insert into repos(name,url,branches)
    values('acme/core','https://github.com/acme/core.git',array['main','staging'])
    returning id`;
  const [asset] = await desk.owner<{ id: string }[]>`
    insert into assets(key,kind,name)
    values('repo:acme/core','repo','acme/core')
    returning id`;
  if (!repo || !asset) throw new Error('Round 3 repo fixture failed');

  await desk.owner`
    insert into deployed_commits(repo_name,environment,provider,commit_sha,deployed_at,updated_at)
    values('acme/core','production','netlify','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',now(),now())`;
  const [finding] = await desk.owner<{ id: string }[]>`
    insert into findings(asset_id,fingerprint,source,rule_id,severity,title,status,location,first_seen_at,last_seen_at)
    values(${asset.id},'fp-r3-1','scanner','gitleaks:generic-api-key','medium',
           'Fixture placeholder key in test data','open',
           '{"path":"apps/hub/src/features/demo/data/sample.ts","branch":"main"}'::jsonb,
           now()-interval '2 days',now())
    returning id`;
  if (!finding) throw new Error('Round 3 finding fixture failed');

  // 1. Findings list + detail: deployment status pill (Prod) + Advisory remediation brief card.
  await page.goto(desk.origin + '/findings');
  await expect(heading(page, 'Findings')).toBeVisible();
  await button(page, 'All findings').click();
  await expect(page.getByText('Fixture placeholder key in test data')).toBeVisible();
  await expect(page.getByText('Prod', { exact: true }).first()).toBeVisible();
  await page.getByRole('link', { name: 'Fixture placeholder key in test data' }).click();
  await expect(page.getByRole('heading', { name: 'Advisory remediation brief' })).toBeVisible();
  await expect(page.getByText('Prod', { exact: true }).first()).toBeVisible();
  await button(page, 'Draft fix brief').click();
  await expect(
    page.getByRole('alert').filter({ hasText: /AI model use is disabled/i })
  ).toBeVisible();
  await expectNoAxeViolations(page, 'finding-detail-advisory-brief');
  await fits(page);

  // 1b. Seeded cached remediation brief + Copy PR checklist path.
  const cachedEvidenceHash = computeFindingEvidenceHash({
    rule_id: 'gitleaks:generic-api-key',
    source: 'scanner',
    severity: 'medium',
    title: 'Fixture placeholder key in test data',
    description: null,
    remediation: null,
    location: { path: 'apps/hub/src/features/demo/data/sample.ts', branch: 'main' },
    evidence: {},
  });
  await desk.owner`
    insert into finding_remediation_briefs (finding_id, evidence_hash, brief, created_by_kind)
    values (
      ${finding.id},
      ${cachedEvidenceHash},
      ${desk.owner.json({
        root_cause: 'Demo data fixture uses a placeholder token pattern flagged by gitleaks.',
        impact: 'No live credential is exposed, but scanner noise obscures real leaks.',
        fix_steps: [
          'Replace the placeholder string with a clearly synthetic test sentinel.',
          'Add a scoped workspace suppression rule if fixture format is required.',
        ],
        suggested_diff_guidance: 'const DEMO_KEY = "demo-placeholder-not-a-secret";',
        verification_commands: ['pnpm --filter @acme/hub exec vitest run'],
        pr_checklist: [
          'Confirm placeholder cannot match live provider credentials.',
          'Re-run gitleaks check locally.',
        ],
        caveats: ['Verify git history does not contain a real credential for this key.'],
      })},
      'system'
    )`;
  await page.addInitScript(() => {
    let copied = '';
    Object.defineProperty(window, '__panoptesCopiedChecklist', {
      get: () => copied,
      configurable: true,
    });
    Object.defineProperty(navigator, 'clipboard', {
      value: {
        writeText: (text: string) => {
          copied = text;
          return Promise.resolve();
        },
      },
      configurable: true,
    });
  });
  await page.goto(desk.origin + '/findings/' + finding.id);
  await expect(page.getByText('Cached ($0)', { exact: true })).toBeVisible();
  await expect(
    page.getByText('Demo data fixture uses a placeholder token pattern flagged by gitleaks.')
  ).toBeVisible();
  await button(page, 'Copy PR checklist').click();
  await expect(
    page.getByRole('status').filter({ hasText: 'PR checklist copied as Markdown.' })
  ).toBeVisible();
  const copiedText = await page.evaluate(
    () =>
      (window as unknown as { __panoptesCopiedChecklist?: string }).__panoptesCopiedChecklist ?? ''
  );
  expect(copiedText).toContain('### Remediation checklist (gitleaks:generic-api-key)');
  expect(copiedText).toContain('pnpm --filter @acme/hub exec vitest run');
  await expectNoAxeViolations(page, 'finding-detail-cached-brief');

  // 2. Workflow rules -> Suppressions & AutoTriage: inline error -> preview -> create -> revoke validation -> revoke.
  await page.goto(desk.origin + '/work');
  await button(page, 'Workflow rules').click();
  await expect(page.getByRole('heading', { name: 'Suppressions & AutoTriage' })).toBeVisible();
  await button(page, 'New suppression').click();
  const supDialog = page.getByRole('dialog', { name: 'New suppression rule' });
  // Exercise inline error state for unscoped catch-all wildcard pattern.
  await supDialog.getByLabel('Rule name').fill('Suppress demo fixture keys');
  await supDialog.getByLabel('Rule pattern (exact or wildcard *)').fill('*:*');
  await supDialog
    .getByLabel('Justification (min 4 characters)')
    .fill('Public non-secret demo catalog fixture.');
  await supDialog.getByRole('button', { name: 'Preview matches', exact: true }).click();
  await expect(
    supDialog.getByRole('alert').filter({ hasText: /Narrow a wildcard rule pattern/i })
  ).toBeVisible();
  // Now enter a properly scoped rule, preview, and create.
  await supDialog.getByLabel('Rule pattern (exact or wildcard *)').fill('gitleaks:generic-api-key');
  await supDialog.getByLabel('Repository (optional)').fill('acme/core');
  await supDialog
    .getByLabel('Path glob (optional, supports * and **)')
    .fill('apps/hub/src/features/*/data/**');
  await supDialog.getByRole('button', { name: 'Preview matches', exact: true }).click();
  await expect(
    supDialog.getByRole('status').filter({ hasText: /1 open finding matches/ })
  ).toBeVisible();
  await supDialog.getByRole('button', { name: 'Create suppression', exact: true }).click();
  await expect(supDialog).toBeHidden();
  await expect(page.getByText('Suppress demo fixture keys')).toBeVisible();
  await expectNoAxeViolations(page, 'workflow-suppressions-active');
  await button(page, 'Revoke').click();
  const revokeDialog = page.getByRole('dialog', { name: 'Revoke suppression rule' });
  // Reject 1-3 char revoke reason inline instead of silently dropping it.
  await revokeDialog.getByLabel('Reason (optional, min 4 characters)').fill('bad');
  await revokeDialog.getByRole('button', { name: 'Confirm revoke', exact: true }).click();
  await expect(
    revokeDialog.getByRole('alert').filter({ hasText: /at least 4 characters/i })
  ).toBeVisible();
  await revokeDialog.getByLabel('Reason (optional, min 4 characters)').fill('Noise removed in PR');
  await revokeDialog.getByRole('button', { name: 'Confirm revoke', exact: true }).click();
  await expect(revokeDialog).toBeHidden();
  await expect(
    page.getByRole('status').filter({ hasText: /Suppression rule revoked/ })
  ).toBeVisible();
  await fits(page);

  // 3. Target-subject alert (on both Alerts and Case Detail) + 39 builtin detections including share_token_probing.
  const [det] = await desk.owner<{ id: string }[]>`
    select id from detections where key = 'share_token_probing'`;
  if (!det) throw new Error('share_token_probing detection missing');
  const [targetCase] = await desk.owner<{ id: string }[]>`
    insert into cases(title,severity,written_by_kind,opened_at,last_alert_at,updated_at)
    values('Share token probing case','medium','system',now(),now(),now())
    returning id`;
  if (!targetCase) throw new Error('Target subject case fixture failed');
  await desk.owner`
    insert into alerts(detection_id,case_id,at,severity,summary,subject_key,first_event_at,last_event_at,event_count,event_ids)
    values(${det.id},${targetCase.id},now(),'medium','Repeated public share token misses','share_family:schedule',
           now()-interval '5 minutes',now(),5,array[]::bigint[])`;
  await page.goto(desk.origin + '/alerts');
  await expect(heading(page, 'Alerts')).toBeVisible();
  await expect(page.getByText('Repeated public share token misses')).toBeVisible();
  await expect(page.getByText('share_family:schedule')).toBeVisible();
  await expectNoAxeViolations(page, 'alerts-target-subject');

  await page.goto(desk.origin + '/cases/' + targetCase.id);
  await expect(page.getByText('Share token probing case')).toBeVisible();
  await expect(page.getByText('share_family:schedule')).toBeVisible();
  await expectNoAxeViolations(page, 'case-detail-target-subject');

  await page.goto(desk.origin + '/detections');
  await expect(heading(page, 'Detections')).toBeVisible();
  const selector = page.getByLabel(/Application rule \(.* of 39 enabled\)/);
  await expect(selector).toBeVisible();
  await selector.selectOption('share_token_probing');
  await expect(page.getByText('Target (target_kind:target_id)')).toBeVisible();
  await expectNoAxeViolations(page, 'detections-target-subject');
  await fits(page);
});

test('a registry read that did not run says so and is never shown as Clean', async ({
  page,
  desk,
}) => {
  await desk.owner`
    insert into registry_versions(ecosystem,package,version,checked_at,outcome,not_run_class)
    values('npm','unread-demo','1.0.0',now(),'not_run','unreachable'),
          ('npm','private-demo','1.0.0',now(),'not_run','not_found')`;
  await desk.owner`
    insert into registry_versions(ecosystem,package,version,checked_at,outcome,install_script)
    values('npm','checked-demo','1.0.0',now(),'ok',false)`;
  await page.goto(desk.origin + '/advisories');
  await button(page, 'Supply chain registry').click();
  const row = (name: string) => page.getByRole('row').filter({ hasText: name });

  await expect(row('checked-demo').getByText('Clean', { exact: true })).toBeVisible();
  await expect(row('unread-demo').getByText('Not run', { exact: true })).toBeVisible();
  await expect(row('unread-demo')).toContainText('Registry unreachable');
  await expect(row('unread-demo')).toContainText('Tried ');
  await expect(row('unread-demo').getByText('Clean', { exact: true })).toHaveCount(0);
  await expect(row('private-demo')).toContainText('Not found in the registry');
  await expect(row('private-demo').getByText('Clean', { exact: true })).toHaveCount(0);
  await expectNoAxeViolations(page, 'supply-not-run');
  await fits(page);
});

test('a screen whose reads fail shows no zero and no green in its summary', async ({
  page,
  desk,
}) => {
  await page.route('**/api/v1/capabilities/**', (route) =>
    route.fulfill({ status: 500, json: { error: { code: 'internal' } } })
  );
  for (const [path, title] of [
    ['/access-data', 'Access & data'],
    ['/attack-paths', 'Attack paths'],
    ['/domains', 'Domains & hosts'],
    ['/ai-posture', 'AI posture'],
    ['/models', 'Models & budget'],
  ] as const) {
    await page.goto(desk.origin + path);
    await expect(heading(page, title)).toBeVisible();
    await expect(page.getByRole('alert').first()).toBeVisible();
    const values = page.locator('dl.parity-kpis dd');
    await expect(values.first()).toHaveText('-');
    expect(
      (await values.allTextContents()).filter((v) => /\b0\b/.test(v)),
      path
    ).toEqual([]);
    await expect(page.locator('dl.parity-kpis dd[data-tone="go"]'), path).toHaveCount(0);
    await fits(page);
  }
  await expectNoAxeViolations(page, 'failed-summary');
});

test('one failed read is explained on its own screen and never replaced by defaults', async ({
  page,
  desk,
}) => {
  const failing = new Set<string>();
  await page.route('**/api/v1/capabilities/**', (route) =>
    failing.has(new URL(route.request().url()).pathname.split('/').at(-1) ?? '')
      ? route.fulfill({ status: 500, json: { error: { code: 'internal' } } })
      : route.continue()
  );
  const open = async (capability: string, address: string, title: string) => {
    failing.clear();
    failing.add(capability);
    await page.goto(desk.origin + address);
    await expect(heading(page, title)).toBeVisible();
  };
  const kpi = (term: string) =>
    page
      .locator('dl.parity-kpis > div')
      .filter({ has: page.getByText(term, { exact: true }) })
      .locator('dd');

  await open('scans.engines_status', '/repositories', 'Repositories & scans');
  await expect(page.getByText(/Scanner engine status could not be loaded/)).toBeVisible();
  await expect(kpi('Scanner engines')).toHaveText('-');
  await expect(kpi('Watched')).toHaveText('0');
  await button(page, 'Scanner engines (14)').click();
  const engines = page.getByRole('region', { name: /^Scanner pipeline/ });
  await expect(engines.getByText('Not loaded', { exact: true })).toBeVisible();
  await expect(engines.getByText(/of 14 enabled/)).toHaveCount(0);
  await expect(engines.locator('.v2-card')).toHaveCount(0);
  await expectNoAxeViolations(page, 'engines-not-loaded');
  await fits(page);

  await open('ciem.summary', '/access-data', 'Access & data');
  await expect(page.getByText(/CIEM totals could not be loaded/)).toBeVisible();
  await expect(kpi('Overly permissive')).toHaveText('-');
  await expect(kpi('Public sensitive')).toHaveText('0');
  await fits(page);

  await open('sources.list', '/hosted-drift', 'Hosted drift & sources');
  await page
    .getByRole('group', { name: /views$/ })
    .getByRole('button', { name: /sources/i })
    .click();
  await expect(page.getByText('Telemetry sources could not be loaded.')).toBeVisible();
  await expect(page.getByText(/No OpenTelemetry service activity/)).toHaveCount(0);

  await open('threatmodel.list', '/threat-model', 'MITRE & threat model');
  await page
    .getByRole('button', { name: /guardrail/i })
    .first()
    .click();
  await expect(page.getByRole('alert').first()).toBeVisible();
  await expect(page.getByText(/No OWASP LLM \/ MCP guardrail audit results/)).toHaveCount(0);
  await fits(page);
});

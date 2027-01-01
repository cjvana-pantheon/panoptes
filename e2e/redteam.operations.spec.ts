import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import AxeBuilder from '@axe-core/playwright';
import type { Locator, Page, Route } from '@playwright/test';
import type { Sql } from '@panoptes/db';
import { expect, test } from './desk.js';

test.use({ actionTimeout: 15_000 });

const keyDirectory = mkdtempSync(path.join(tmpdir(), 'panoptes-redteam-ui-'));
const keyFile = path.join(keyDirectory, 'host.key');
writeFileSync(keyFile, randomBytes(32), { mode: 0o400 });
const previousKey = process.env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE;
process.env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE = keyFile;
test.afterAll(() => {
  if (previousKey === undefined) delete process.env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE;
  else process.env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE = previousKey;
  rmSync(keyDirectory, { recursive: true, force: true });
});

const button = (root: Page | Locator, name: string) =>
  root.getByRole('button', { name, exact: true });
const capability = (name: string) => '**/api/v1/capabilities/' + name;
const unavailable = (route: Route) =>
  route.fulfill({
    status: 503,
    contentType: 'application/json',
    body: JSON.stringify({ error: { code: 'internal', message: 'Synthetic unavailable' } }),
  });

async function operation(page: Page, origin: string, name: string, data: object) {
  const response = await page.request.post(origin + '/api/v1/capabilities/' + name, {
    headers: { origin },
    data,
  });
  expect(response.status(), name).toBe(200);
  return (await response.json()) as { result: { id: string } };
}

async function seedEngagement(owner: Sql): Promise<string> {
  const [engagement] = await owner<{ id: string }[]>`
    insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
    values ('Northwind Ledger API review', 'Acme Cloud', 'gray_box', 'example.test API')
    returning id`;
  return engagement!.id;
}

async function openPanel(page: Page, origin: string): Promise<void> {
  await page.goto(origin + '/pentests');
  await button(page, 'Red team').click();
  await expect(page.getByRole('heading', { level: 1, name: 'Internal red team' })).toBeVisible();
}

async function accessible(page: Page): Promise<void> {
  await page.evaluate(async () => {
    await document.fonts.ready;
    await Promise.all(
      document.getAnimations().map((animation) => animation.finished.catch(() => {}))
    );
  });
  expect(
    (
      await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'])
        .analyze()
    ).violations
  ).toEqual([]);
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)
  ).toBeLessThanOrEqual(1);
}

async function queued(owner: Sql, kind: string): Promise<number> {
  const [row] = await owner<
    { count: number }[]
  >`select count(*)::int as count from scan_jobs where kind = ${kind}`;
  return row!.count;
}

async function saveWhileBusy(
  page: Page,
  name: string,
  dialog: Locator,
  submit: string
): Promise<void> {
  const release = Promise.withResolvers<void>();
  let waiting = false;
  await page.route(
    capability(name),
    async (route) => {
      waiting = true;
      await release.promise;
      await route.continue();
    },
    { times: 1 }
  );
  try {
    await button(dialog, submit).click();
    await expect.poll(() => waiting).toBe(true);
    await expect(button(dialog, 'Cancel')).toBeDisabled();
    for (const control of await dialog.locator('input,select,textarea').all())
      await expect(control).toBeDisabled();
    await page.keyboard.press('Escape');
    await expect(dialog).toBeVisible();
  } finally {
    release.resolve();
  }
  await expect(dialog).toBeHidden();
}

test('red-team controls create and authorize workflows, queue each action and retain persisted evidence', async ({
  page,
  desk,
}) => {
  test.setTimeout(180_000);
  const errors: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  const engagement = await seedEngagement(desk.owner);
  await desk.owner`insert into repos (name, url, branches) values ('demo/api-service', 'https://github.com/demo/api-service.git', array['main'])`;
  const listRelease = Promise.withResolvers<void>();
  await page.route(
    capability('redteam.workflow_list'),
    async (route) => {
      await listRelease.promise;
      await route.continue();
    },
    { times: 1 }
  );
  try {
    await openPanel(page, desk.origin);
    await expect(
      page.getByRole('status').filter({ hasText: 'Loading workflows...' })
    ).toBeVisible();
  } finally {
    listRelease.resolve();
  }
  await expect(page.getByText('Create a workflow to begin.', { exact: false })).toBeVisible();
  await button(page, 'New workflow').click();
  const create = page.getByRole('dialog', { name: 'New authorized red-team workflow' });
  const controls = create.locator('input,select,textarea,button');
  const reached = new Set<number>();
  for (let step = 0; step < (await controls.count()) + 1; step++) {
    reached.add(
      await controls.evaluateAll((elements) =>
        elements.indexOf(document.activeElement as HTMLElement)
      )
    );
    await page.keyboard.press('Tab');
  }
  expect([...reached].filter((index) => index >= 0)).toHaveLength(await controls.count());
  await create.getByLabel('PTaaS engagement', { exact: true }).selectOption(engagement);
  await create.getByLabel('Workflow name').fill('Northwind Ledger offensive review');
  await create.getByLabel('Scope rules').fill('invalid scope');
  await button(create, 'Create draft').press('Enter');
  await expect(create.getByRole('alert')).toContainText('Use "include example.test"');
  await create
    .getByLabel('Scope rules')
    .fill('include example.test\nexclude example.test/private/*');
  await create.getByLabel('Mode', { exact: true }).selectOption('bounty');
  await create.getByLabel('Environment', { exact: true }).selectOption('staging');
  await create.getByLabel('Execution', { exact: true }).selectOption('offensive');
  await create.getByLabel('Requests / second / host').fill('2');
  await create.getByLabel('Model budget (micro-dollars)').fill('5000');
  await create.getByLabel('Authorization (optional)').fill('Bearer synthetic-principal-a');
  await button(create, 'Add principal').click();
  await create.getByLabel('Principal 2 name').fill('user-b');
  await create.getByLabel('Role', { exact: true }).nth(1).fill('user');
  await create.getByLabel('Tenant', { exact: true }).nth(1).fill('tenant-b');
  await create.getByLabel('Authorization (optional)').nth(1).fill('Bearer synthetic-principal-b');
  await button(create, 'Add principal').click();
  await button(create, 'Remove principal').last().click();
  await page.route(capability('redteam.workflow_create'), unavailable, { times: 1 });
  await button(create, 'Create draft').click();
  await expect(create.getByRole('alert')).toBeVisible();
  await expect(create.getByLabel('Workflow name')).toHaveValue('Northwind Ledger offensive review');
  await saveWhileBusy(page, 'redteam.workflow_create', create, 'Create draft');
  await expect(page.getByText('Engagement: Northwind Ledger API review')).toBeVisible();
  await expect(button(page, 'Start')).toBeDisabled();
  await button(page, 'New workflow').click();
  await expect(create.getByLabel('Authorization (optional)').first()).toHaveValue('');
  await page.keyboard.press('Escape');
  await expect(button(page, 'New workflow')).toBeFocused();
  await button(page, 'Acknowledge active testing').click();
  await expect(button(page, 'Start')).toBeEnabled();
  for (const [triggerName, dialogName] of [
    ['New workflow', 'New authorized red-team workflow'],
    ['Add surface', 'Add a surface manually'],
    ['Record artifact', 'Record a test artifact'],
    ['Offensive action', 'Queue an offensive action'],
  ]) {
    const trigger = button(page, triggerName!);
    const dialog = page.getByRole('dialog', { name: dialogName! });
    await trigger.click();
    await page.keyboard.press('Escape');
    await expect(dialog).toBeHidden();
    await expect(trigger).toBeFocused();
    await trigger.click();
    await button(dialog, 'Cancel').click();
    await expect(dialog).toBeHidden();
    await expect(trigger).toBeFocused();
  }
  await button(page, 'Start').click();
  await expect.poll(() => queued(desk.owner, 'redteam.map')).toBe(1);
  await button(page, 'Safe probes').click();
  await expect.poll(() => queued(desk.owner, 'redteam.test')).toBe(1);
  await page.getByLabel('Agent provider (blank = active)').selectOption('ollama');
  await page.getByLabel('Agent profile').selectOption('audit_review');
  await button(page, 'Recon agent').click();
  await expect.poll(() => queued(desk.owner, 'redteam.agent')).toBe(1);

  await button(page, 'Add surface').click();
  const surface = page.getByRole('dialog', { name: 'Add a surface manually' });
  await surface.getByLabel('Kind', { exact: true }).selectOption('route');
  await surface.getByLabel('Location', { exact: true }).fill('/api/login');
  await surface.getByLabel('Method', { exact: true }).selectOption('POST');
  await surface.getByLabel('Reach', { exact: true }).selectOption('user');
  await surface.getByLabel('Note', { exact: true }).fill('Synthetic login boundary');
  await page.route(capability('redteam.surface_create'), unavailable, { times: 1 });
  await button(surface, 'Add surface').press('Enter');
  await expect(surface.getByRole('alert')).toBeVisible();
  await expect(surface.getByLabel('Location', { exact: true })).toHaveValue('/api/login');
  await saveWhileBusy(page, 'redteam.surface_create', surface, 'Add surface');
  await expect(
    page.getByRole('table', { name: 'Red-team coverage checks' }).getByRole('row')
  ).not.toHaveCount(1);

  await button(page, 'Record artifact').click();
  const artifact = page.getByRole('dialog', { name: 'Record a test artifact' });
  await artifact.getByLabel('Artifact description').fill('Synthetic marker');
  await artifact.getByLabel('Cleanup instructions').fill('Remove synthetic marker after review.');
  await saveWhileBusy(page, 'redteam.artifact_create', artifact, 'Record artifact');
  await expect(page.getByText('Cleanup: Remove synthetic marker after review.')).toBeVisible();
  await button(page, 'Mark cleaned').click();
  await expect(button(page, 'Mark cleaned')).toHaveCount(0);

  const offensive = page.getByRole('dialog', { name: 'Queue an offensive action' });
  async function openOffensive(action: string) {
    await button(page, 'Offensive action').click();
    await offensive.getByLabel('Action', { exact: true }).selectOption(action);
    if (action !== 'repository_build') {
      const surfaceId = await desk.owner<
        { id: string }[]
      >`select id from redteam_surfaces where location = '/api/login'`;
      await offensive.getByLabel('Reviewed surface').selectOption(surfaceId[0]!.id);
    }
  }
  await openOffensive('exploit_chain');
  await button(offensive, 'Queue offensive action').click();
  await expect(offensive.getByRole('alert')).toContainText('Acknowledge');
  await offensive
    .getByText('I authorize these write requests or build scripts within the workflow scope.')
    .click();
  await offensive.getByLabel('Steps (JSON)').fill('[]');
  await button(offensive, 'Queue offensive action').click();
  await expect(offensive.getByRole('alert')).toBeVisible();
  await offensive
    .getByLabel('Steps (JSON)')
    .fill(
      '[{"method":"POST","path":"/api/login","body_template":"{\\"password\\":\\"synthetic-placeholder\\"}"}]'
    );
  await button(offensive, 'Queue offensive action').click();
  await expect(offensive.getByRole('alert')).toBeVisible();
  await expect(offensive.getByLabel('Steps (JSON)')).toHaveValue(/synthetic-placeholder/);
  await offensive
    .getByLabel('Steps (JSON)')
    .fill('[{"method":"POST","path":"/api/login","body_template":"{}"}]');
  await saveWhileBusy(page, 'redteam.offensive_queue', offensive, 'Queue offensive action');
  await expect.poll(() => queued(desk.owner, 'redteam.offensive')).toBe(1);
  for (const action of ['brute_force', 'credential_stuffing']) {
    await openOffensive(action);
    for (const principal of await offensive
      .getByRole('group', { name: 'Sealed principals' })
      .getByRole('checkbox')
      .all())
      await principal.uncheck();
    await offensive
      .getByText('I authorize these write requests or build scripts within the workflow scope.')
      .click();
    await button(offensive, 'Queue offensive action').click();
    await expect(offensive.getByRole('alert')).toContainText('sealed principal');
    await offensive.getByRole('checkbox').first().check();
    if (action === 'brute_force') {
      await expect(
        offensive.getByLabel('Action', { exact: true }).locator('option:checked')
      ).toHaveText('Credential variations');
      await offensive.getByLabel('Total attempts (1-100)').fill('2');
      await expect(
        offensive.getByText(
          'Maximum total across selected principals in selection order. A blocked or failed dispatch ends the action early.'
        )
      ).toBeVisible();
      const explanation = offensive.locator('[id$="-credential-variation-help"]');
      await expect(explanation).toContainText(
        "Each principal's first request uses its original sealed authorization value."
      );
      await expect(explanation).toContainText(
        'Later rounds append :1, :2, and so on to the entire value.'
      );
      await expect(explanation).toContainText('Authorization header');
      await expect(explanation).toContainText('{{authorization}}');
      await expect(explanation).toContainText('No password list or dictionary is searched.');
      await expect(offensive.getByRole('checkbox').last()).toHaveAttribute(
        'aria-describedby',
        /credential-variation-help$/
      );
      await accessible(page);
      await page.screenshot({
        path: `/private/tmp/pr120-credential-variations-${page.viewportSize()?.width ?? 0}.png`,
        fullPage: true,
      });
    }
    await offensive.getByLabel('Body template').fill('{"principal":"{{principal}}"}');
    await offensive.getByLabel('Content type').selectOption('application/json');
    await button(offensive, 'Queue offensive action').click();
    await expect(offensive).toBeHidden();
  }
  await openOffensive('repository_build');
  await expect(
    offensive.getByText(
      'The standard scanner image includes npm and pnpm. Yarn requires a custom toolchain.'
    )
  ).toBeVisible();
  await offensive.getByLabel('Allowlisted build command').selectOption('npm run build');
  await offensive
    .getByText('I authorize these write requests or build scripts within the workflow scope.')
    .click();
  await button(offensive, 'Queue offensive action').click();
  await expect(offensive).toBeHidden();
  await expect.poll(() => queued(desk.owner, 'redteam.offensive')).toBe(4);
  await page.route(capability('redteam.workflow_report'), unavailable, { times: 1 });
  await button(page, 'Report').click();
  await expect(page.getByRole('alert')).toBeVisible();
  const download = page.waitForEvent('download');
  await button(page, 'Report').click();
  const saved = await download;
  expect(await readFile(await saved.path(), 'utf8')).toContain('Northwind Ledger offensive review');
  await button(page, 'Revoke execution consent').click();
  await expect(button(page, 'Start')).toBeDisabled();
  await expect(button(page, 'Safe probes')).toBeDisabled();
  await expect(button(page, 'Offensive action')).toBeDisabled();
  await expect(button(page, 'Hunt first check')).toBeDisabled();
  await page.reload();
  await button(page, 'Red team').click();
  await expect(button(page, 'Acknowledge active testing')).toBeVisible();
  await expect(button(page, 'Start')).toBeDisabled();
  await button(page, 'Acknowledge active testing').click();
  await expect(button(page, 'Start')).toBeEnabled();
  await accessible(page);
  await page.emulateMedia({ forcedColors: 'active', reducedMotion: 'reduce' });
  await expect(button(page, 'Start')).toBeVisible();
  await button(page, 'Start').focus();
  await page.keyboard.press('Tab');
  await expect(button(page, 'Safe probes')).toBeFocused();
  await page.screenshot({
    path: `/private/tmp/pr120-forced-${page.viewportSize()?.width ?? 0}.png`,
    fullPage: true,
  });
  await page.emulateMedia({ media: 'print', forcedColors: 'none' });
  await expect(page.getByRole('heading', { name: 'Internal red team' })).toBeVisible();
  await page.emulateMedia({ media: 'screen' });
  await page.evaluate(() => {
    document.documentElement.style.zoom = '1.25';
  });
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)
  ).toBeLessThanOrEqual(1);
  await page.evaluate(() => {
    document.documentElement.style.zoom = '';
  });
  await button(page, 'Engagements & retests').click();
  await expect(page.getByRole('heading', { name: 'Pentests & retests' })).toBeVisible();
  await page.reload();
  await button(page, 'Red team').click();
  await expect(page.getByText('Synthetic marker', { exact: true })).toBeVisible();
  expect(errors).toEqual([]);
});

test('review drafts, dirty check selections, failures and every detail page remain reachable', async ({
  page,
  desk,
}) => {
  test.setTimeout(180_000);
  const engagementId = await seedEngagement(desk.owner);
  await desk.owner`insert into repos (name, url, branches)
    values ('demo/api-service', 'https://github.com/demo/api-service.git', array['main'])`;
  const created = await operation(page, desk.origin, 'redteam.workflow_create', {
    engagement_id: engagementId,
    name: 'Northwind Ledger review ledger',
    base_url: 'https://example.test',
    source_repo: 'demo/api-service',
    source_branch: 'main',
    scopes: [{ pattern: 'example.test' }],
    write_acknowledged: true,
  });
  const workflowId = created.result.id;
  await operation(page, desk.origin, 'redteam.surface_create', {
    workflow_id: workflowId,
    surface: {
      kind: 'route',
      location: '/api/ledger',
      method: 'GET',
      reach: 'user',
      note: 'Synthetic source note',
    },
  });
  const [surface] = await desk.owner<
    { id: string }[]
  >`select id from redteam_surfaces where workflow_id = ${workflowId}`;
  const checks = await desk.owner<
    { id: string }[]
  >`select id from redteam_checks where workflow_id = ${workflowId} order by risk_score desc, id`;
  await desk.owner`update redteam_checks set review_status = 'pending', note = 'Synthetic blocked review note', unblock_reason = 'Need a second tenant' where id = ${checks[0]!.id}`;
  await desk.owner`insert into redteam_evidence (workflow_id, check_id, kind, summary, request_meta, response_meta, digest_sha256)
    values (${workflowId}, ${checks[0]!.id}, 'manual', 'Synthetic evidence receipt', '{"method":"GET"}'::jsonb, '{"status":200}'::jsonb, ${'a'.repeat(64)})`;
  const output = {
    assessment: 'confirmed',
    summary: 'Synthetic review draft',
    note: 'Needs human review',
    finding: {
      title: 'Synthetic ledger tenant exposure',
      severity: 'high',
      confidence: 'confirmed',
      reproduction: 'Open the synthetic ledger from the other synthetic tenant.',
      impact: 'A synthetic tenant can read the other synthetic tenant ledger.',
      remediation: 'Check the synthetic tenant ownership before returning the ledger.',
    },
    new_surfaces: [
      {
        kind: 'route',
        location: '/api/suggested',
        method: 'GET',
        reach: 'user',
        params: [{ name: 'id', in: 'query', tags: ['tenant'] }],
        tags: ['review'],
        note: 'Synthetic suggested source',
        source: 'synthetic:agent',
        source_path: 'src/api.ts',
        source_line: 3,
      },
      {
        kind: 'route',
        location: '/api/rejected-proposal',
        method: 'GET',
        reach: 'user',
        params: [],
        tags: [],
        note: 'Synthetic proposal for explicit rejection',
        source: 'synthetic:agent',
      },
    ],
    offensive_actions: [{ action: 'repository_build', command: 'pnpm build' }],
  };
  await desk.owner`insert into redteam_agent_runs (workflow_id, surface_id, check_id, role, state, output, review_status, provider, model_used, requested_profile)
    values (${workflowId}, ${surface!.id}, ${checks[0]!.id}, 'hunt', 'done', ${desk.owner.json(output)}, 'pending', 'ollama', 'synthetic-model', 'investigation')`;
  const detailRelease = Promise.withResolvers<void>();
  await page.route(
    capability('redteam.workflow_get'),
    async (route) => {
      await detailRelease.promise;
      await route.continue();
    },
    { times: 1 }
  );
  try {
    await openPanel(page, desk.origin);
    await expect(
      page.getByRole('status').filter({ hasText: 'Loading workflow details...' })
    ).toBeVisible();
  } finally {
    detailRelease.resolve();
  }
  const table = page.getByRole('table', { name: 'Red-team coverage checks' });
  await expect(table.getByText('Human review: pending').first()).toBeVisible();
  await table
    .getByText(/Evidence \(/)
    .first()
    .click();
  await expect(table.getByText('Synthetic evidence receipt')).toBeVisible();
  await expect(table.getByText('Synthetic blocked review note')).toBeVisible();
  const rows = table.getByRole('row');
  await rows.nth(1).getByRole('combobox').selectOption('pass');
  await rows.nth(2).getByRole('combobox').selectOption('na');
  const release = Promise.withResolvers<void>();
  const handler = async (route: Route) => {
    await release.promise;
    await route.continue();
  };
  await page.route(capability('redteam.check_update'), handler, { times: 1 });
  try {
    await button(rows.nth(1), 'Save review').click();
    await expect(button(rows.nth(2), 'Save review')).toBeDisabled();
    await expect(rows.nth(2).getByRole('combobox')).toBeDisabled();
  } finally {
    release.resolve();
  }
  await expect(button(rows.nth(2), 'Save review')).toBeEnabled();
  await expect(rows.nth(2).getByRole('combobox')).toHaveValue('na');
  await button(rows.nth(2), 'Save review').click();
  await expect(page.getByRole('status').filter({ hasText: 'Saved na review.' })).toBeVisible();
  await rows.nth(2).getByRole('combobox').selectOption('blocked');
  await page.route(capability('redteam.check_update'), unavailable, { times: 1 });
  await button(rows.nth(2), 'Save review').click();
  await expect(page.getByRole('alert')).toBeVisible();
  await expect(rows.nth(2).getByRole('combobox')).toHaveValue('blocked');
  await button(rows.nth(2), 'Save review').click();
  await expect(page.getByRole('status').filter({ hasText: 'Saved blocked review.' })).toBeVisible();
  await page.getByText('Review complete draft', { exact: true }).click();
  await expect(page.getByText('synthetic-model', { exact: false })).toBeVisible();
  await expect(page.getByText('"source_path": {', { exact: false })).toBeVisible();
  await expect(
    page.getByText('Finding: Synthetic ledger tenant exposure', { exact: true })
  ).toBeVisible();
  await expect(
    page.getByText('Reproduction: Open the synthetic ledger from the other synthetic tenant.', {
      exact: true,
    })
  ).toBeVisible();
  await expect(
    page.getByText('Impact: A synthetic tenant can read the other synthetic tenant ledger.', {
      exact: true,
    })
  ).toBeVisible();
  await expect(
    page.getByText(
      'Remediation: Check the synthetic tenant ownership before returning the ledger.',
      { exact: true }
    )
  ).toBeVisible();
  await button(page, 'Accept draft').click();
  const accept = page.getByRole('dialog', { name: 'Accept agent draft?' });
  await button(accept, 'Cancel').click();
  await button(page, 'Accept draft').click();
  await page.route(capability('redteam.agent_review'), unavailable, { times: 1 });
  await button(accept, 'Accept draft').click();
  await expect(accept.getByRole('alert')).toBeVisible();
  await saveWhileBusy(page, 'redteam.agent_review', accept, 'Accept draft');
  await expect(page.getByRole('heading', { name: 'Agent drafts', exact: true })).toBeFocused();
  const [filed] = await desk.owner<
    { finding_id: string | null; review_status: string; engagement_id: string | null }[]
  >`
    select rf.finding_id, rf.review_status, f.evidence->>'engagement_id' as engagement_id
    from redteam_findings rf left join findings f on f.id = rf.finding_id
    where rf.workflow_id = ${workflowId} and rf.title = 'Synthetic ledger tenant exposure'`;
  expect(filed?.review_status).toBe('accepted');
  expect(filed?.finding_id).toBeTruthy();
  expect(filed?.engagement_id).toBe(engagementId);
  await expect(table.getByText('finding', { exact: true }).first()).toBeVisible();
  await expect(
    page
      .getByRole('heading', { name: 'Findings and artifacts' })
      .locator('..')
      .getByText('Synthetic ledger tenant exposure', { exact: true })
  ).toBeVisible();
  await button(page, 'Review and queue action').click();
  const offensive = page.getByRole('dialog', { name: 'Queue an offensive action' });
  await expect(offensive.getByRole('checkbox')).not.toBeChecked();
  await expect(offensive.getByLabel('Action', { exact: true })).toHaveValue('repository_build');
  await expect(offensive.getByLabel('Allowlisted build command')).toHaveValue('pnpm build');
  await button(offensive, 'Cancel').click();
  await button(page, 'Review and queue action').click();
  await expect(offensive.getByRole('checkbox')).not.toBeChecked();
  await offensive.getByRole('checkbox').check();
  await saveWhileBusy(page, 'redteam.offensive_queue', offensive, 'Queue offensive action');
  await expect.poll(() => queued(desk.owner, 'redteam.offensive')).toBe(1);
  const [proposedJob] = await desk.owner<{ state: string; payload: unknown }[]>`
    select state, payload from scan_jobs where kind = 'redteam.offensive'
      and payload->>'workflow_id' = ${workflowId}`;
  expect(proposedJob?.state).toBe('queued');
  expect(proposedJob?.payload).toMatchObject({
    workflow_id: workflowId,
    action: 'repository_build',
    command: 'pnpm build',
    acknowledged: true,
  });
  await button(page, 'Queue verify').click();
  await button(page, 'Hunt first check').click();
  await expect.poll(() => queued(desk.owner, 'redteam.agent')).toBe(2);
  const suggestions = page.getByRole('heading', { name: 'Agent-suggested surfaces' }).locator('..');
  const acceptedSurface = suggestions.locator(':scope > div').filter({ hasText: '/api/suggested' });
  await button(acceptedSurface, 'Accept').click();
  await expect(acceptedSurface).toHaveCount(0);
  const rejectedSurface = suggestions
    .locator(':scope > div')
    .filter({ hasText: '/api/rejected-proposal' });
  await button(rejectedSurface, 'Reject').click();
  await expect(page.getByRole('heading', { name: 'Agent-suggested surfaces' })).toHaveCount(0);
  const decisions = await desk.owner<{ location: string; review_status: string }[]>`
    select location, review_status from redteam_surfaces where workflow_id = ${workflowId}
      and location in ('/api/suggested', '/api/rejected-proposal') order by location`;
  expect(decisions).toEqual([
    { location: '/api/rejected-proposal', review_status: 'rejected' },
    { location: '/api/suggested', review_status: 'accepted' },
  ]);
  await desk.owner`insert into redteam_agent_runs (workflow_id, role, state, output, review_status)
    values (${workflowId}, 'recon', 'done', ${desk.owner.json({ assessment: 'needs_evidence', summary: 'Synthetic rejected draft', note: 'Review before execution', new_surfaces: [], offensive_actions: [] })}, 'pending')`;
  await button(page, 'Refresh').click();
  await button(page, 'Reject draft').click();
  await expect(button(page, 'Reject draft')).toHaveCount(0);

  // Populate second pages without running scanner jobs or external model calls.
  await desk.owner`insert into redteam_surfaces (workflow_id, dedupe_key, kind, location, reach, source, origin, review_status, created_at)
    select ${workflowId}, 'synthetic-page-' || n, 'route', '/api/page-' || n, 'anyone', 'synthetic', 'agent', 'pending', now() + n * interval '1 second' from generate_series(1, 51) n`;
  await desk.owner`insert into redteam_artifacts (workflow_id, description, cleanup, created_at)
    select ${workflowId}, 'Synthetic artifact ' || n, 'Remove synthetic ' || n, now() + n * interval '1 second' from generate_series(1, 51) n`;
  await desk.owner`insert into redteam_evidence (workflow_id, kind, summary, digest_sha256, created_at)
    select ${workflowId}, 'manual', 'Synthetic page evidence ' || n, ${'b'.repeat(64)}, now() + n * interval '1 second' from generate_series(1, 51) n`;
  await desk.owner`insert into redteam_findings (workflow_id, title, severity, confidence, reproduction, impact, remediation, review_status, created_at)
    select ${workflowId}, 'Synthetic finding ' || n, 'info', 'likely', 'Step one', 'Synthetic impact', 'Review scope', 'not_required', now() + n * interval '1 second' from generate_series(1, 51) n`;
  await desk.owner`insert into redteam_agent_runs (workflow_id, role, state, review_status, error, created_at)
    select ${workflowId}, 'recon', 'failed', 'not_required', 'Synthetic failure ' || n, now() - n * interval '1 second' from generate_series(1, 51) n`;
  await desk.owner`insert into redteam_checks (workflow_id, surface_id, check_class, risk_score, priority, rationale, required_principals, auto_probe)
    select ${workflowId}, id, 'exposure', 40, 'medium', 'Synthetic page coverage', 'none', 'http'
    from redteam_surfaces where workflow_id = ${workflowId} and dedupe_key like 'synthetic-page-%'`;
  await button(page, 'Refresh').click();
  for (const list of ['Surfaces', 'Checks', 'Artifacts', 'Evidence', 'Findings']) {
    const pages = page.getByRole('group', { name: list + ' pages', exact: true });
    await button(pages, 'Next page').click();
    await expect(button(pages, 'Previous page')).toBeEnabled();
    await button(pages, 'Previous page').click();
    await expect(button(pages, 'Next page')).toBeEnabled();
  }
  const drafts = page.getByRole('group', { name: 'Agent draft pages' });
  await button(drafts, 'Next page').click();
  await expect(button(drafts, 'Previous page')).toBeEnabled();
  await button(drafts, 'Previous page').click();
  await accessible(page);

  const surfacePages = page.getByRole('group', { name: 'Surfaces pages', exact: true });
  await page.route(
    capability('redteam.workflow_get'),
    (route) =>
      route.fulfill({
        status: 503,
        contentType: 'application/json',
        body: JSON.stringify({ error: { code: 'internal', message: 'Synthetic unavailable' } }),
      }),
    { times: 1 }
  );
  await button(surfacePages, 'Next page').click();
  await expect(page.getByText('Workflow details are unavailable.', { exact: false })).toBeVisible();
  await button(surfacePages, 'Previous page').click();
  await expect(page.getByRole('heading', { name: 'Coverage ledger' })).toBeVisible();

  await button(page, 'Record artifact').click();
  const artifact = page.getByRole('dialog', { name: 'Record a test artifact' });
  await page.route(
    capability('redteam.artifact_create'),
    (route) =>
      route.fulfill({
        status: 503,
        contentType: 'application/json',
        body: JSON.stringify({ error: { code: 'internal', message: 'Synthetic unavailable' } }),
      }),
    { times: 1 }
  );
  await artifact.getByLabel('Artifact description').fill('Retained synthetic artifact');
  await button(artifact, 'Record artifact').click();
  await expect(artifact.getByRole('alert')).toBeVisible();
  await expect(artifact.getByLabel('Artifact description')).toHaveValue(
    'Retained synthetic artifact'
  );
  await button(artifact, 'Record artifact').click();
  await expect(artifact).toBeHidden();
});

test('workflow read failures retry engagement loading and members retain only permitted actions', async ({
  page,
  desk,
}) => {
  test.setTimeout(120_000);
  const engagementId = await seedEngagement(desk.owner);
  await operation(page, desk.origin, 'redteam.workflow_create', {
    engagement_id: engagementId,
    name: 'Northwind Ledger member review',
    scopes: [{ pattern: 'example.test' }],
  });
  await desk.owner`insert into redteam_workflows (engagement_id, name, mode, environment, created_at)
    select ${engagementId}, 'Synthetic workflow page ' || n, 'internal', 'local', now() - n * interval '1 second'
    from generate_series(1, 51) n`;
  await page.route(capability('ptaas.engagements_list'), (route) => route.abort(), { times: 2 });
  await openPanel(page, desk.origin);
  await expect(page.getByRole('alert')).toBeVisible();
  await button(page, 'Retry').click();
  await expect(page.getByText('Engagement: Northwind Ledger API review')).toBeVisible();
  await expect(page.getByLabel('Workflow', { exact: true }).getByRole('option')).toHaveCount(52);
  await page
    .getByLabel('Workflow', { exact: true })
    .selectOption({ label: 'Synthetic workflow page 51 (intake)' });
  await expect(page.getByText('No scope rules. No traffic is authorized.')).toBeVisible();
  await page.route(capability('redteam.workflow_list'), unavailable, { times: 1 });
  await button(page, 'Refresh').click();
  await expect(page.getByRole('alert')).toBeVisible();
  await expect(page.getByText('Create a workflow to begin.', { exact: false })).toHaveCount(0);
  await button(page, 'Retry').click();
  await expect(page.getByLabel('Workflow', { exact: true }).getByRole('option')).toHaveCount(52);
  await desk.owner`update accounts set role = 'member' where id = ${desk.accountId}`;
  await page.reload();
  await button(page, 'Red team').click();
  await expect(
    page.getByText('You can review drafts and reports.', { exact: false })
  ).toBeVisible();
  for (const name of [
    'New workflow',
    'Start',
    'Safe probes',
    'Offensive action',
    'Recon agent',
    'Revoke execution consent',
  ])
    await expect(button(page, name)).toHaveCount(0);
  await expect(button(page, 'Report')).toBeVisible();
  await accessible(page);
});

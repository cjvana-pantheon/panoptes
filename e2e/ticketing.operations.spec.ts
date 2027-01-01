import { randomUUID } from 'node:crypto';
import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import type { Sql } from '@panoptes/db';
import { z } from 'zod';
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

async function send<T>(
  page: Page,
  origin: string,
  name: string,
  data: object,
  schema: z.ZodType<T>
): Promise<T> {
  const reply = await page.request.post(origin + '/api/v1/capabilities/' + name, {
    headers: { origin },
    data,
  });
  expect(reply.status(), `${name}: ${await reply.text()}`).toBe(200);
  return z.object({ result: schema }).parse(await reply.json()).result;
}

async function seedConnection(owner: Sql) {
  await owner`
    insert into alert_sinks (kind, name, enabled, target_config)
    values ('jira', 'Acme Jira', false,
            ${owner.json({ site_url: 'https://jira.example.com', email: 'desk@example.com' })})`;
}

async function seedFleet(page: Page, origin: string) {
  await send(
    page,
    origin,
    'cloudposture.account_upsert',
    { provider: 'gcp', account_key: 'acme-cloud', display_name: 'Acme Cloud' },
    z.unknown()
  );
  const host = (name: string, group: string, severity: string) => ({
    resource_kind: 'vm_instance',
    resource_uid: name,
    name,
    cloud_project: 'acme-prod',
    resource_group: group,
    owner_team: 'payments',
    exposure: 'private',
    software: [
      {
        purl: 'pkg:deb/debian/openssl@3.0.1',
        ecosystem: 'deb',
        package_name: 'openssl',
        version: '3.0.1',
        source_layer: 'os_package',
        vulnerabilities: [
          { id: 'CVE-2026-90001', severity, fixed_version: '3.0.2' },
          { id: 'CVE-2026-90002', severity: 'low', fixed_version: '3.0.2' },
        ],
      },
    ],
    software_snapshot: {
      id: randomUUID(),
      taken_at: new Date().toISOString(),
      finalize: true,
      expected_count: 1,
    },
  });
  await send(
    page,
    origin,
    'inventory.fleet_ingest',
    {
      account_key: 'acme-cloud',
      resources: [host('edge-01', 'edge', 'high'), host('ledger-01', 'ledger', 'high')],
    },
    z.unknown()
  );
}

const planShape = z.object({
  config_hash: z.string(),
  plan_hash: z.string(),
  finding_count: z.number(),
  tracked_count: z.number(),
  skipped_counts: z.record(z.string(), z.number()),
  coverage_status: z.string(),
  new_tickets: z.number(),
  actions: z.array(
    z.object({
      position: z.number(),
      action: z.string(),
      outcome: z.string(),
      group_label: z.object({ text: z.string() }),
      part_index: z.number(),
      detail: z.object({ text: z.string() }),
    })
  ),
});

/** Stores the plan the server makes now, the way the worker's preview does. */
async function storePreview(
  page: Page,
  origin: string,
  owner: Sql,
  policyId: string,
  fields: { readonly check: 'ok' | 'failed'; readonly problems: readonly string[] }
) {
  const plan = await send(
    page,
    origin,
    'ticketing.plan_preview',
    { policy_id: policyId, limit: 100 },
    planShape
  );
  const at = new Date();
  const [run] = await owner<{ id: string }[]>`
    insert into ticketing_sync_runs (
      policy_id, mode, status, config_hash, plan_hash, finding_count, tracked_count, created_count,
      skipped_counts, field_check, field_problems, coverage_status, summary, started_at, finished_at
    ) values (
      ${policyId}, 'preview', ${fields.check === 'ok' ? 'ok' : 'partial'}, ${plan.config_hash},
      ${plan.plan_hash}, ${plan.finding_count}, ${plan.tracked_count}, ${plan.new_tickets},
      ${owner.json(plan.skipped_counts)}, ${fields.check}, ${[...fields.problems]},
      ${plan.coverage_status}, 'Stored the plan.', ${at}, ${at}
    ) returning id`;
  for (const action of plan.actions)
    await owner`
      insert into ticketing_sync_run_actions
        (run_id, position, action, outcome, group_label, part_index, detail)
      values (${run!.id}, ${action.position}, ${action.action}, ${action.outcome},
              ${action.group_label.text}, ${action.part_index}, ${action.detail.text}::text::jsonb)`;
}

test('sets up a policy, reads its plan and lets it write only after an approval', async ({
  page,
  desk,
}) => {
  await seedFleet(page, desk.origin);
  await seedConnection(desk.owner);
  const main = page.getByRole('main');
  const dialog = page.getByRole('dialog');
  await page.goto(desk.origin + '/ticketing');
  await expect(page.getByRole('heading', { level: 1, name: 'Jira ticketing' })).toBeVisible();
  await expect(main.getByText('No policies yet.')).toBeVisible();
  await checkPage(page, 'policies-empty');

  await button(page, 'New policy').click();
  await expect(page.getByRole('heading', { name: 'New policy' })).toBeFocused();
  await expect(main.getByLabel('Jira connection')).toContainText('Acme Jira');
  await button(page, 'Save policy').click();
  await expect(main.getByLabel('Name', { exact: true })).toBeFocused();
  await expect(main.getByRole('alert')).toHaveCount(2);
  await main.getByLabel('Name', { exact: true }).fill('Fleet tickets');
  await main.getByLabel('Project key').fill('sec');
  await main.getByLabel('Severity field').fill('10050');
  await main.getByLabel('Severity: Critical').fill('P0');
  await button(page, 'Save policy').click();
  await expect(main.getByRole('alert')).toHaveText(
    Array.from({ length: 4 }, () => 'Give the Jira option.')
  );
  await expect(main.getByLabel('Severity: High')).toBeFocused();
  for (const [level, option] of [
    ['High', 'id:10042'],
    ['Medium', 'P2'],
    ['Low', 'P3'],
    ['Info', 'P4'],
  ] as const)
    await main.getByLabel('Severity: ' + level).fill(option);
  await main.getByLabel('Squad field').fill('customfield_10051');
  await main.getByLabel('Squad options').fill('payments = Payments Squad');
  await checkPage(page, 'policy-form');
  await button(page, 'Save policy').click();
  await expect(main.getByText('Policy saved.')).toBeVisible();
  const row = main.getByRole('listitem').filter({ hasText: 'Fleet tickets' });
  await expect(row).toContainText('Off');
  await expect(row).toContainText('Task in SEC, through Acme Jira.');
  const [saved] = await desk.owner<
    { id: string; mode: string; field_mapping: unknown }[]
  >`select id, mode, field_mapping from ticketing_sync_policies`;
  expect(saved).toMatchObject({
    mode: 'preview',
    field_mapping: {
      severity_field_id: 'customfield_10050',
      severity_options: { critical: { value: 'P0' }, high: { id: '10042' } },
      squad_options: { payments: { value: 'Payments Squad' } },
    },
  });

  await button(page, 'See plan of Fleet tickets').click();
  await expect(dialog.getByText('2 changes, with 2 new tickets')).toBeVisible();
  await dialog.getByText('Findings without a ticket').click();
  await expect(dialog.getByText('2: below the lowest severity')).toBeVisible();
  await dialog.getByText('What it writes').first().click();
  await expect(dialog.getByText('customfield_10050: option 10042').first()).toBeVisible();
  await expect(dialog.getByText('customfield_10051: Payments Squad').first()).toBeVisible();
  await expect(dialog.getByRole('region').first()).toContainText('CVE-2026-90001');
  await checkPage(page, 'plan');
  await button(page, 'Close').click();

  await storePreview(page, desk.origin, desk.owner, saved!.id, {
    check: 'failed',
    problems: ['customfield_10050 (severity) has no option named P4 for info.'],
  });
  await button(page, 'Runs of Fleet tickets').click();
  await expect(main.getByText('Fields do not match Jira')).toBeVisible();
  await main.getByRole('button', { name: /^Read the preview run/ }).click();
  await expect(dialog.getByText('has no option named P4')).toBeVisible();
  await expect(dialog.getByText('Turn the policy on first.')).toBeVisible();
  await button(page, 'Close').click();
  await button(page, 'Policies').click();
  await button(page, 'Edit Fleet tickets').click();
  await main.getByLabel('Run this policy').check();
  await main.getByLabel('Severity: Info').fill('Low');
  await button(page, 'Save policy').click();
  await expect(row).toContainText('Preview');

  await button(page, 'Runs of Fleet tickets').click();
  await main.getByRole('button', { name: /^Read the preview run/ }).click();
  await expect(dialog.getByText('Jira does not have every mapped field')).toBeVisible();
  await expect(button(page, 'Let it write to Jira')).toHaveCount(0);
  await button(page, 'Close').click();
  await storePreview(page, desk.origin, desk.owner, saved!.id, { check: 'ok', problems: [] });
  await button(page, 'Refresh').click();
  await main
    .getByRole('button', { name: /^Read the preview run/ })
    .first()
    .click();
  await expect(button(page, 'Let it write to Jira')).toBeDisabled();
  await dialog.getByLabel('I read the plan').check();
  await checkPage(page, 'approval');
  await desk.owner`update ticketing_sync_policies set min_severity = 'low'`;
  await button(page, 'Let it write to Jira').click();
  await expect(dialog.getByRole('alert')).toContainText('The settings or the plan changed');
  await expect(button(page, 'Let it write to Jira')).toBeDisabled();
  await button(page, 'Close').click();
  await desk.owner`update ticketing_sync_policies set min_severity = 'medium'`;
  await main
    .getByRole('button', { name: /^Read the preview run/ })
    .first()
    .click();
  await dialog.getByLabel('I read the plan').check();
  await button(page, 'Let it write to Jira').click();
  await expect(main.getByText('The policy is live.')).toBeVisible();
  const mode = async () =>
    (
      await desk.owner<
        { mode: string; approved_by: string | null }[]
      >`select mode, approved_by from ticketing_sync_policies`
    )[0];
  expect(await mode()).toEqual({ mode: 'live', approved_by: desk.accountId });
  await checkPage(page, 'runs');

  await button(page, 'Policies').click();
  await expect(row).toContainText('Live');
  await checkPage(page, 'policies');
  await button(page, 'Edit Fleet tickets').click();
  await expect(main.getByText('This policy is live.')).toBeVisible();
  await main.getByLabel('Minutes between runs').fill('30');
  await button(page, 'Save policy').click();
  await expect(main.getByText('Policy saved.')).toBeVisible();
  expect((await mode())?.mode).toBe('live');
  await button(page, 'Stop writing to Jira for Fleet tickets').click();
  await dialog.getByRole('button', { name: 'Stop writing', exact: true }).click();
  await expect(main.getByText('The policy is back in preview')).toBeVisible();
  expect(await mode()).toEqual({ mode: 'preview', approved_by: null });
});

async function seedTickets(owner: Sql) {
  await seedConnection(owner);
  const [policy] = await owner<{ id: string }[]>`
    insert into ticketing_sync_policies (name, project_key, alert_sink_id)
    select 'Fleet tickets', 'SEC', id from alert_sinks returning id`;
  const add = async (state: string, label: string, key: string | null, digit: string) => {
    const [link] = await owner<{ id: string }[]>`
      insert into ticketing_sync_links (
        policy_id, group_key, group_label, marker, site_url, project_key, external_issue_key,
        state, original_severity, synced_severity
      ) values (
        ${policy!.id}, ${digit.repeat(64)}, ${label}, ${'panoptes-' + digit.repeat(24)},
        'https://jira.example.com', 'SEC', ${key}, ${state}, 'high', ${key === null ? null : 'medium'}
      ) returning id`;
    return link!.id;
  };
  const open = await add('open', 'High vulnerabilities on edge', 'SEC-100', 'a');
  await add('create_unknown', 'High vulnerabilities on ledger', null, 'b');
  await add('missing', 'High vulnerabilities on batch', 'SEC-102', 'c');
  await owner`
    insert into ticketing_sync_items (
      policy_id, link_id, vuln_id, claimed_as, resource_uid, resource_name, software_ids,
      package_name, installed_versions, fixed_versions, source_layer, original_severity,
      effective_severity, kev_state, first_detected, affected_at, state, state_reason,
      state_changed_at
    ) values (
      ${policy!.id}, ${open}, 'CVE-2026-90001', array['CVE-2026-90001'], 'edge-01', 'edge-01',
      ${[randomUUID()]}, 'openssl', array['3.0.1'], array['3.0.2'], 'os_package', 'high', 'medium',
      'not_listed', '2026-12-20', now(), 'withdrawn_claim', 'claim_withdrawn', now()
    )`;
}

test('settles unconfirmed tickets and puts one under a risk exception', async ({ page, desk }) => {
  await seedTickets(desk.owner);
  const main = page.getByRole('main');
  const dialog = page.getByRole('dialog');
  const row = (text: string) => main.getByRole('listitem').filter({ hasText: text });
  await page.goto(desk.origin + '/ticketing');
  await button(page, 'Tickets').click();
  await expect(row('on edge')).toContainText('in Jira, high when it was found');
  await expect(main.getByRole('link', { name: 'SEC-100' })).toHaveAttribute(
    'href',
    'https://jira.example.com/browse/SEC-100'
  );
  await expect(row('on edge').getByRole('button', { name: /^Settle/ })).toHaveCount(0);
  await checkPage(page, 'tickets');

  await button(page, 'Findings on SEC-100').click();
  await expect(dialog.getByText('Claim withdrawn')).toBeVisible();
  await expect(dialog.getByText('so this is not a fix')).toBeVisible();
  await checkPage(page, 'findings');
  await button(page, 'Close').click();

  await row('on ledger')
    .getByRole('button', { name: /^Settle/ })
    .click();
  await expect(dialog.getByRole('link')).toHaveAttribute('href', /jql=labels.*panoptes-b{24}/);
  await button(page, 'Save answer').click();
  await expect(dialog.getByRole('alert')).toHaveText('Choose an answer.');
  await dialog.getByLabel('Jira has no such ticket').check();
  await button(page, 'Save answer').click();
  await expect(dialog.getByRole('alert')).toContainText('Search Jira first.');
  await checkPage(page, 'settle');
  await dialog.getByLabel('Jira has the ticket').check();
  await dialog.getByLabel('Ticket key').fill('SEC-100');
  await button(page, 'Save answer').click();
  await expect(dialog.getByRole('alert')).toContainText('another tracked ticket has that key');
  await dialog.getByLabel('Jira has no such ticket').check();
  await dialog.getByLabel('I searched for the label').check();
  await button(page, 'Save answer').click();
  await expect(dialog).toBeHidden();
  await expect(main.getByText('creates the ticket if its findings')).toBeVisible();
  await expect(row('on ledger')).toContainText('Not created yet');

  await button(page, 'Settle SEC-102').click();
  await dialog.getByLabel('Jira has the ticket').check();
  await expect(dialog.getByLabel('Ticket key')).toHaveValue('SEC-102');
  await dialog.getByLabel('Ticket key').fill('sec-103');
  await button(page, 'Save answer').click();
  await expect(main.getByRole('link', { name: 'SEC-103' })).toBeVisible();

  await button(page, 'Risk exception for SEC-100').click();
  await dialog.getByLabel('Last day (optional)').fill('2020-01-01');
  await button(page, 'Put under an exception').click();
  await expect(dialog.getByRole('alert')).toHaveText('Choose a day that is not over.');
  await dialog.getByLabel('Last day (optional)').fill('2099-01-31');
  await dialog.getByLabel('Note (optional)').fill('Waiting for the vendor image.');
  await checkPage(page, 'exception');
  await button(page, 'Put under an exception').click();
  await expect(row('on edge')).toContainText('Risk exception');
  await expect(row('on edge')).toContainText('Waiting for the vendor image.');
  await button(page, 'Risk exception for SEC-100').click();
  await expect(dialog.getByLabel('Last day (optional)')).toHaveValue('2099-01-31');
  await button(page, 'End exception').click();
  await expect(main.getByText('Exception ended.')).toBeVisible();
  await expect(row('on edge').getByText('Risk exception', { exact: true })).toHaveCount(0);

  await main.getByLabel('State', { exact: true }).selectOption('closed_manual');
  await expect(main.getByText('No tickets match this filter.')).toBeVisible();
});

test('lets a member read policies, runs and tickets without changing them', async ({
  page,
  desk,
}) => {
  await seedTickets(desk.owner);
  await desk.owner`update accounts set role = 'member' where id = ${desk.accountId}`;
  const main = page.getByRole('main');
  await page.goto(desk.origin + '/ticketing');
  await expect(main.getByText('Only administrators can change')).toBeVisible();
  await expect(button(page, 'See plan of Fleet tickets')).toBeVisible();
  await expect(button(page, 'New policy')).toHaveCount(0);
  await expect(button(page, 'Edit Fleet tickets')).toHaveCount(0);
  await button(page, 'Tickets').click();
  await expect(button(page, 'Findings on SEC-100')).toBeVisible();
  await expect(main.getByRole('button', { name: /^(Settle|Risk exception)/ })).toHaveCount(0);
  await button(page, 'Runs').click();
  await expect(main.getByText('No runs yet.')).toBeVisible();
  await checkPage(page, 'member');
});

test('says why a sink without a credential cannot be tested or enabled', async ({ page, desk }) => {
  await seedConnection(desk.owner);
  // The form does not show the issue type, so an edit has to leave it alone.
  await desk.owner`
    update alert_sinks set target_config = target_config || '{"issue_type":"Bug"}'::jsonb`;
  await page.goto(desk.origin + '/providers');
  const send = button(page, 'Send test alert to Acme Jira');
  await expect(send).toBeDisabled();
  await expect(send).toHaveAccessibleDescription(/^No credential is stored\./);
  const reason = await page.getByText(/^No credential is stored\./).boundingBox();
  expect(reason?.height).toBeLessThan(60);
  await checkPage(page, 'sink-without-credential');

  await button(page, 'Edit sink Acme Jira').click();
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByLabel('Jira account email')).toHaveValue('desk@example.com');
  await dialog.getByLabel('Jira project key').fill('SEC');
  await dialog.getByLabel('Enable delivery for this sink').check();
  await dialog.getByRole('button', { name: 'Save sink' }).click();
  await expect(dialog.getByRole('alert')).toContainText('No credential is stored for this sink');
  await dialog.getByLabel('Enable delivery for this sink').uncheck();
  await dialog.getByRole('button', { name: 'Save sink' }).click();
  await expect(dialog).toHaveCount(0);
  const [saved] = await desk.owner<{ target_config: Record<string, unknown> }[]>`
    select target_config from alert_sinks`;
  expect(saved?.target_config).toEqual({
    site_url: 'https://jira.example.com',
    project_key: 'SEC',
    email: 'desk@example.com',
    issue_type: 'Bug',
  });

  await desk.owner`
    insert into alert_sink_secrets
      (sink_id, key_version, iv, ciphertext, auth_tag, secret_masked, secret_fingerprint)
    select id, 1, decode(repeat('00', 12), 'hex'), decode('00', 'hex'),
           decode(repeat('00', 16), 'hex'), '****1234', repeat('0', 64)
    from alert_sinks`;
  await page.reload();
  await expect(send).toBeEnabled();
  await send.click();
  await expect(page.getByText('Queued synthetic test alert to Jira')).toBeVisible();
});

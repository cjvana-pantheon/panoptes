// End-to-end Playwright + WCAG 2.2 AA axe-core verification of the 4 integrated
// security operations workspaces across desktop, tablet, and phone viewports:
//   1. Behavioral Intelligence (/detections)
//   2. Smart WAF Mitigations + Paired Remediation Follow-Ups (/findings/:id + /work)
//   3. Runtime EDR (eBPF) (/cloud-posture -> Runtime EDR (eBPF) tab)
//   4. High-Volume Partitioned SIEM (/events -> SIEM tab)
// All fixtures use synthetic Northwind Ledger / example.com data with zero static secrets.

import AxeBuilder from '@axe-core/playwright';
import { invoke, type Ctx } from '@panoptes/capabilities';
import type { Sql } from '@panoptes/db';
import type { Page } from '@playwright/test';
import { expect, test } from './desk.js';

const heading = (page: Page, name: string) =>
  page.getByRole('heading', { level: 1, name, exact: true });

const fits = async (page: Page) =>
  expect
    .poll(() => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth))
    .toBeLessThanOrEqual(1);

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

function trackBrowserErrors(page: Page) {
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });
  page.on('pageerror', (err) => pageErrors.push(String(err)));
  return () => {
    expect(consoleErrors, 'console errors').toEqual([]);
    expect(pageErrors, 'page errors').toEqual([]);
  };
}

function adminCtx(desk: { app: Sql; accountId: string }): Ctx {
  return {
    db: desk.app,
    actor: {
      kind: 'account',
      id: desk.accountId,
      scopes: ['read', 'triage', 'run', 'admin'],
    },
    now: () => new Date(),
  };
}

async function seedBehavioralInsight(desk: { owner: Sql }) {
  const [campaign] = await desk.owner<{ id: string }[]>`
    insert into behavioral_campaigns (
      campaign_key, source, pattern_class, severity, status, title, summary,
      confidence, shared_indicators, actor_keys, insight_count, first_seen_at, last_seen_at
    )
    values (
      'camp-northwind-exfil-001',
      'northwind-app',
      'data_exfiltration_staging',
      'high',
      'active',
      'Northwind Ledger coordinated export wave',
      'Multiple synthetic service actors staged off-hours ledger exports over a shared egress ASN.',
      0.91,
      ${desk.owner.json({
        shared_asn: 'AS64512',
        target_prefix: 'ledger_exports',
      })}::jsonb,
      array['user:northwind-ops-42', 'api_key:northwind-batch-07'],
      2,
      now() - interval '3 hours',
      now() - interval '10 minutes'
    )
    returning id`;
  if (!campaign) throw new Error('Behavioral campaign fixture failed');

  const [insight] = await desk.owner<{ id: string }[]>`
    insert into behavioral_insights (
      fingerprint, source, subject_kind, subject_id, pattern_class, severity, status,
      anomaly_score, ml_confidence, autoencoder_error, epistemic_uncertainty,
      mahalanobis_distance, markov_surprise, beaconing_score,
      kill_chain_stages, mitre_techniques, title, summary,
      feature_attributions, counterfactuals, evidence, event_ids,
      model_version, campaign_id, first_seen_at, last_seen_at
    )
    values (
      'beh_northwind_e2e_exfil_001',
      'northwind-app',
      'user',
      'northwind-ops-42',
      'data_exfiltration_staging',
      'high',
      'open',
      88,
      0.94,
      0.62,
      0.04,
      9.4,
      0.78,
      0.21,
      array['collection', 'exfiltration'],
      array['T1530', 'T1567'],
      'Northwind Ledger bulk ledger export staging',
      'Synthetic off-hours bulk export burst across ledger tables from a novel ASN.',
      ${desk.owner.json([
        {
          feature: 'exfil_action_ratio',
          value: 0.85,
          attribution: 2.41,
          direction: 'risk_up',
        },
        {
          feature: 'novel_asn_ratio',
          value: 1.0,
          attribution: 1.32,
          direction: 'risk_up',
        },
      ])}::jsonb,
      ${desk.owner.json([
        {
          feature: 'exfil_action_ratio',
          current_value: 0.85,
          target_value: 0.05,
          projected_score: 32,
          score_delta: -56,
          summary: 'Lower exfiltration action ratio toward baseline.',
        },
      ])}::jsonb,
      ${desk.owner.json({
        host: 'ledger-api-01.example.com',
        src_ip: '198.51.100.44',
      })}::jsonb,
      array[]::bigint[],
      'panoptes-behavioral-v2.0.0',
      ${campaign.id}::uuid,
      now() - interval '2 hours',
      now() - interval '5 minutes'
    )
    returning id`;
  if (!insight) throw new Error('Behavioral insight fixture failed');
  return insight;
}

test('Behavioral intelligence distinguishes an empty insight list from an analysis that never ran', async ({
  page,
  desk,
}) => {
  const assertCleanBrowser = trackBrowserErrors(page);
  await desk.owner`
    insert into events (source, actor_kind, actor_id, at, action, outcome, ingest_key)
    values ('northwind-app', 'user', 'northwind-ops-42', now() - interval '5 minutes',
            'sign_in', 'success', 'northwind-login')`;
  await page.goto(desk.origin + '/detections');
  const panel = page.getByRole('region', { name: 'Behavioral intelligence' });
  const empty = panel.getByText('None recorded', { exact: true });
  await expect(empty).toBeVisible();
  await expect(panel).toContainText(/hourly analysis.*24 hours/i);
  await expect(panel.getByLabel('Analysis window')).toHaveValue('24h');
  await panel.getByRole('button', { name: 'Analyze window' }).press('Enter');
  await expect(panel).toContainText('Analyzed 24h window: 1 profile updated, 0 insights');
  await expect(empty).toBeVisible();
  expect(
    await desk.owner`
    select event_count from behavioral_profiles
    where subject_id = 'northwind-ops-42' and window_name = '24h'`
  ).toEqual([{ event_count: 1 }]);
  await expectNoAxeViolations(page, 'behavioral-insights-empty');
  await fits(page);
  await expect(panel.getByText(/zero egress/i).first()).toBeVisible();
  await page.setViewportSize({ width: 320, height: 844 });
  await fits(page);
  assertCleanBrowser();
});

test('Behavioral Intelligence panel on /detections renders local zero-egress ML model info, seeded insights, and passes axe + layout checks', async ({
  page,
  desk,
}) => {
  const assertCleanBrowser = trackBrowserErrors(page);
  const insight = await seedBehavioralInsight(desk);

  await page.goto(desk.origin + '/detections');
  await expect(heading(page, 'Detections')).toBeVisible();

  const panel = page.getByRole('region', { name: /Behavioral intelligence/i });
  await expect(panel).toBeVisible();

  // Local zero-egress ML model info renders honestly.
  await expect(panel.getByText(/zero egress/i).first()).toBeVisible();
  await expect(panel.getByText(/panoptes-behavioral-v\d+\.\d+\.\d+/).first()).toBeVisible();
  await expect(panel.getByText(/Macro-F1/i).first()).toBeVisible();

  // Seeded behavioral insight row and status/pattern/MITRE badges render.
  const insightRow = panel
    .getByRole('listitem')
    .filter({ hasText: 'Northwind Ledger bulk ledger export staging' });
  await expect(insightRow).toBeVisible();
  await expect(insightRow).toContainText('northwind-ops-42');
  await expect(insightRow.getByText('Open', { exact: true }).first()).toBeVisible();
  await expect(
    insightRow.getByText('Data exfiltration staging', { exact: true }).first()
  ).toBeVisible();
  await expect(insightRow.getByText('T1530', { exact: true })).toBeVisible();

  // Seeded coordinated campaign renders.
  await expect(panel.getByText('Northwind Ledger coordinated export wave')).toBeVisible();
  await expect(panel.getByText('Active', { exact: true }).first()).toBeVisible();
  const campaigns = panel.getByRole('list', { name: 'Coordinated behavioral campaigns' });
  await expect(campaigns).toContainText('Involved actors (2)');
  await expect(campaigns.getByText('1 insight', { exact: true })).toBeVisible();

  await expectNoAxeViolations(page, 'detections-behavioral-intelligence');
  await fits(page);

  // Exercise insight review transition (Acknowledge -> Acknowledged).
  await insightRow.getByRole('button', { name: 'Acknowledge', exact: true }).click();
  await expect(insightRow.getByText('Acknowledged', { exact: true }).first()).toBeVisible();
  const [reviewed] = await desk.owner<{ status: string }[]>`
    select status from behavioral_insights where id = ${insight.id}::uuid`;
  expect(reviewed?.status).toBe('acknowledged');

  assertCleanBrowser();
});

test('Behavioral insight review and promotion require a fresh decision after a concurrent update', async ({
  page,
  desk,
}) => {
  const { id } = await seedBehavioralInsight(desk);
  await page.goto(desk.origin + '/detections');
  const panel = page.getByRole('region', { name: 'Behavioral intelligence' });
  const row = panel.getByRole('list', { name: 'Behavioral insights', exact: true });
  const button = (name: string) => row.getByRole('button', { name, exact: true });
  const conflict = panel.getByRole('alert').filter({ hasText: 'This insight changed' });
  await row.getByText('Evidence payload', { exact: true }).click();
  await expect(row.getByText('ledger-api-01.example.com')).toBeVisible();

  // The class stays the same, but the operator never saw this escalation.
  await desk.owner`
    update behavioral_insights set severity = 'critical', updated_at = updated_at + interval '1 second',
      evidence = ${desk.owner.json({ host: 'ledger-api-02.example.com' })}
    where id = ${id}`;
  const review = page.waitForResponse('**/capabilities/behavior.insight_review');
  await button('Dismiss').click();
  expect((await review).status()).toBe(409);
  expect(
    await desk.owner`select status, reviewed_at from behavioral_insights where id = ${id}`
  ).toEqual([{ status: 'open', reviewed_at: null }]);
  await expect(conflict).toBeVisible();
  await expect(row.getByText('Critical', { exact: true })).toBeVisible();
  await expect(row.getByText('ledger-api-02.example.com')).toBeVisible();
  await expect(row).not.toContainText('ledger-api-01.example.com');
  await fits(page);

  await button('Dismiss').click();
  await expect(row.getByText('Dismissed', { exact: true })).toBeVisible();
  await expect(conflict).toBeHidden();
  await page.reload();
  await expect(row.getByText('Dismissed', { exact: true })).toBeVisible();
  await button('Reopen').click();
  await expect(row.getByText('Open', { exact: true })).toBeVisible();

  await desk.owner`
    update behavioral_insights set updated_at = updated_at + interval '1 second',
      summary = 'Northwind Ledger revised export volume.' where id = ${id}`;
  const promotion = page.waitForResponse('**/capabilities/behavior.insight_promote');
  await button('Promote to case').click();
  expect((await promotion).status()).toBe(409);
  expect(await desk.owner`select id from cases`).toHaveLength(0);
  await expect(conflict).toBeVisible();
  await expect(row).toContainText('Northwind Ledger revised export volume.');
  await button('Promote to case').click();
  // A failed subject query must leave the directly linked case evidence accessible.
  let failSubject = true;
  await page.route('**/capabilities/behavior.insights_list', (route) => {
    if (failSubject && route.request().postData()?.includes('subject_kind')) {
      failSubject = false;
      return route.fulfill({
        status: 503,
        json: { error: { code: 'internal', message: 'Temporarily unavailable' } },
      });
    }
    return route.continue();
  });
  await row.getByRole('link', { name: /Open case/ }).click();
  await expect(heading(page, 'Northwind Ledger bulk ledger export staging')).toBeVisible();
  await expect(page.getByRole('list', { name: 'Case behavioral insights' })).toContainText(
    'Linked to case'
  );
  const retry = page.getByRole('button', { name: 'Retry subject matches' });
  await expect(retry).toBeVisible();
  const retriedSubject = page.waitForResponse(
    (response) =>
      response.url().endsWith('/behavior.insights_list') &&
      response.request().postData()?.includes('subject_kind') === true
  );
  await retry.click();
  expect((await retriedSubject).ok()).toBe(true);
  await expect(retry).toBeHidden();
  await expect(page.getByRole('list', { name: 'Case behavioral insights' })).toContainText(
    'Linked to case'
  );
  await expect(page.getByText('Some subject matches could not be loaded.')).toHaveCount(0);
  expect(await page.pageErrors()).toEqual([]);
});

test('A behavioral review conflict survives a filtered reload and the latest evidence remains accessible', async ({
  page,
  desk,
}) => {
  const { id } = await seedBehavioralInsight(desk);
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.goto(desk.origin + '/detections');
  const panel = page.getByRole('region', { name: 'Behavioral intelligence' });
  const status = panel.getByLabel('Insight status');
  await status.selectOption('open');
  await expect(panel.getByRole('button', { name: 'Analyze window' })).toHaveCount(0);
  const row = panel.getByRole('list', { name: 'Behavioral insights', exact: true });
  await expect(row).toContainText('northwind-ops-42');
  await desk.owner`update behavioral_insights set status='acknowledged',
    reviewed_at=now(), updated_at=updated_at+interval '1 second' where id=${id}`;
  await row.getByRole('button', { name: 'Dismiss', exact: true }).click();
  await expect(panel.getByText('No matches', { exact: true })).toBeVisible();
  await expect(panel.getByRole('alert')).toContainText(
    'Northwind Ledger bulk ledger export staging'
  );
  await expect(status).toHaveValue('open');
  await panel.getByRole('button', { name: 'Clear filters' }).press('Enter');
  await expect(status).toBeFocused();
  await expect(row).toContainText('Acknowledged');
  await desk.owner`update behavioral_insights set updated_at=updated_at+interval '1 second',
    evidence=${desk.owner.json({ host: 'ledger-api-03.example.com' })} where id=${id}`;
  await row.getByText('Evidence payload').click();
  await row.getByRole('button', { name: 'Refresh insight' }).click();
  await expect(row).toContainText('ledger-api-03.example.com');
  await expect(panel.getByRole('alert')).toHaveCount(0);
  await fits(page);
});

test('Behavioral insights and campaigns retry independently without showing empty results for a failed read', async ({
  page,
  desk,
}) => {
  await seedBehavioralInsight(desk);
  for (const operation of ['insights_list', 'campaigns_list']) {
    await page.route(
      '**/capabilities/behavior.' + operation,
      (route) =>
        route.fulfill({
          status: 503,
          json: { error: { code: 'internal', message: 'Temporarily unavailable' } },
        }),
      { times: 1 }
    );
  }
  await page.goto(desk.origin + '/detections');
  const panel = page.getByRole('region', { name: 'Behavioral intelligence' });
  const campaigns = panel.getByRole('button', { name: 'Retry campaigns' });
  await expect(campaigns).toBeVisible();
  await expect(panel.getByText('None recorded', { exact: true })).toHaveCount(0);
  await panel.getByRole('button', { name: 'Retry insights' }).click();
  await expect(panel.getByRole('list', { name: 'Behavioral insights', exact: true })).toContainText(
    'northwind-ops-42'
  );
  await campaigns.click();
  await expect(panel.getByText('Northwind Ledger coordinated export wave')).toBeVisible();
  await expect(panel.getByRole('alert')).toHaveCount(0);
});

test('Smart WAF Mitigation Card on /findings/:id enforces temporary-only framing, pairs a follow-up on /work, and never closes the finding', async ({
  page,
  desk,
}) => {
  const assertCleanBrowser = trackBrowserErrors(page);

  const [asset] = await desk.owner<{ id: string }[]>`
    insert into assets (key, kind, name)
    values ('repo:northwind/ledger-api', 'repo', 'northwind/ledger-api')
    returning id`;
  if (!asset) throw new Error('Asset fixture failed');

  const findingTitle = 'Northwind Ledger SQL injection in order lookup endpoint';
  const [finding] = await desk.owner<{ id: string }[]>`
    insert into findings (
      asset_id, fingerprint, source, rule_id, severity, title, description,
      status, location, evidence, first_seen_at, last_seen_at
    )
    values (
      ${asset.id}::uuid,
      'fp-northwind-sqli-orders-001',
      'scanner',
      'opengrep:sql-injection',
      'high',
      ${findingTitle},
      'Unsanitized SQL query via query parameter order_id on GET /api/v1/user_orders at api.example.com',
      'open',
      ${desk.owner.json({
        path: 'apps/api/src/routes/orders.ts',
        route: '/api/v1/user_orders',
        method: 'GET',
        parameter: 'order_id',
      })}::jsonb,
      ${desk.owner.json({
        hostname: 'api.example.com',
        http_method: 'GET',
        route_path: '/api/v1/user_orders',
        parameter: 'order_id',
      })}::jsonb,
      now() - interval '1 day',
      now()
    )
    returning id`;
  if (!finding) throw new Error('SQLi finding fixture failed');

  await page.goto(desk.origin + '/findings/' + finding.id);
  await expect(heading(page, findingTitle)).toBeVisible();

  const wafSection = page.getByRole('region', { name: /Temporary WAF mitigation/i });
  await expect(wafSection).toBeVisible();

  // Non-negotiable framing banner must be prominent before and after recording.
  await expect(wafSection.getByText(/Temporary mitigation only/i).first()).toBeVisible();

  // Wait for deterministic WAF suggestions to finish loading.
  const openRecordButton = wafSection.getByRole('button', {
    name: /Record temporary mitigation/i,
  });
  await expect(openRecordButton).toBeVisible();

  // Verify the 5 core WAF providers across desktop/tablet button tracks and phone select.
  const coreProviders = ['Cloudflare', 'AWS WAFv2', 'ModSecurity', 'NGINX', 'Cloud Armor'];
  const providerGroup = wafSection.getByRole('group', { name: /WAF provider/i });
  if (await providerGroup.isVisible()) {
    for (const provider of coreProviders) {
      await expect(
        providerGroup.getByRole('button', { name: provider, exact: true })
      ).toBeVisible();
    }
    await providerGroup.getByRole('button', { name: 'AWS WAFv2', exact: true }).click();
    await expect(
      providerGroup.getByRole('button', { name: 'AWS WAFv2', exact: true })
    ).toHaveAttribute('aria-pressed', 'true');
    await providerGroup.getByRole('button', { name: 'Cloudflare', exact: true }).click();
    await expect(
      providerGroup.getByRole('button', { name: 'Cloudflare', exact: true })
    ).toHaveAttribute('aria-pressed', 'true');
  } else {
    const providerSelect = wafSection.getByRole('combobox', { name: 'WAF provider', exact: true });
    await expect(providerSelect).toBeVisible();
    const optionLabels = await providerSelect.locator('option').allTextContents();
    for (const provider of coreProviders) {
      expect(optionLabels).toContain(provider);
    }
    await providerSelect.selectOption('aws_waf');
    await expect(providerSelect).toHaveValue('aws_waf');
    await providerSelect.selectOption('cloudflare');
    await expect(providerSelect).toHaveValue('cloudflare');
  }

  // Record a temporary WAF mitigation + auto-paired root-cause remediation follow-up.
  const followupTitle = 'Parameterize Northwind order_id SQL query';
  await openRecordButton.click();
  const recordForm = wafSection.getByRole('form', {
    name: /Record temporary mitigation/i,
  });
  await expect(recordForm).toBeVisible();
  await recordForm.getByLabel('Follow-up title').fill(followupTitle);
  await recordForm.getByRole('button', { name: /Record mitigation and pair follow-up/i }).click();
  await expect(recordForm).toBeHidden();

  const recordedList = wafSection.getByRole('list', {
    name: /Recorded temporary mitigations/i,
  });
  await expect(recordedList).toBeVisible();
  await expect(recordedList).toContainText('Audit only');
  await expect(recordedList).toContainText('Cloudflare');

  // Critical governance invariant: recording a temporary WAF rule NEVER closes the finding.
  const headerStatus = page.locator('.finding-heading [data-finding-status="open"]');
  await expect(headerStatus).toBeVisible();
  await expect(headerStatus).toContainText('Open');

  const [dbFinding] = await desk.owner<{ status: string }[]>`
    select status from findings where id = ${finding.id}::uuid`;
  expect(dbFinding?.status).toBe('open');

  const [dbMitigation] = await desk.owner<{ id: string; rule_mode: string; provider: string }[]>`
    select id, rule_mode, provider from finding_mitigations where finding_id = ${finding.id}::uuid`;
  expect(dbMitigation?.rule_mode).toBe('audit_only');
  expect(dbMitigation?.provider).toBe('cloudflare');

  const [dbFollowup] = await desk.owner<{ id: string; status: string; title: string }[]>`
    select id, status, title from remediation_followups where finding_id = ${finding.id}::uuid`;
  expect(dbFollowup?.status).toBe('open');
  expect(dbFollowup?.title).toBe(followupTitle);

  // Paired follow-up is also visible directly on Finding Detail.
  const followupSection = page.getByRole('region', {
    name: /Root-cause remediation follow-ups/i,
  });
  await expect(followupSection).toContainText(followupTitle);

  await fits(page);
  await expectNoAxeViolations(page, 'finding-detail-waf-mitigation-and-followup');

  // Record what a test of the rule showed. The finding stays open.
  const evidence = 'A request with a test payload appeared in the audit log.';
  await recordedList.getByRole('button', { name: 'Record a check' }).click();
  const checkDialog = page.getByRole('dialog', { name: 'Record a check' });
  await checkDialog.getByLabel('What the test showed').fill(evidence);
  await fits(page);
  await expectNoAxeViolations(page, 'finding-detail-mitigation-check');
  await checkDialog.getByRole('button', { name: 'Record check' }).click();
  await expect(checkDialog).toBeHidden();
  await expect(recordedList).toContainText(evidence);
  await expect(headerStatus).toBeVisible();

  // A finding that no WAF rule fits can still have a temporary control on the host.
  const [hostFinding] = await desk.owner<{ id: string }[]>`
    insert into findings (
      asset_id, fingerprint, source, rule_id, severity, title, status, location, evidence,
      first_seen_at, last_seen_at
    )
    values (
      ${asset.id}::uuid, 'fp-northwind-exposed-key-001', 'scanner', 'gitleaks:generic-api-key',
      'high', 'Exposed signing key in the Northwind build image', 'open',
      ${desk.owner.json({ path: 'config/env.sample' })}::jsonb, '{}'::jsonb, now(), now()
    )
    returning id`;
  await page.goto(desk.origin + '/findings/' + hostFinding!.id);
  await wafSection.getByRole('button', { name: 'Record a temporary control' }).click();
  await expect(recordForm.getByLabel('Mitigation kind')).toHaveValue('host_firewall');
  await expect(recordForm.getByLabel('WAF provider')).toHaveCount(0);
  await recordForm.getByLabel('Rule name').fill('block-metadata');
  await recordForm.getByLabel('Target scope').fill('host=build-01.example.com');
  await recordForm.getByLabel('Rule expression').fill('ip daddr 192.0.2.254 drop');
  await recordForm.getByRole('button', { name: /Record mitigation and pair follow-up/i }).click();
  await expect(recordForm).toBeHidden();
  await expect(recordedList).toContainText('Host firewall');
  await expect(recordedList).toContainText('Not checked in this mode yet');
  await expect(recordedList.getByRole('button', { name: 'WAF telemetry' })).toHaveCount(0);
  await fits(page);
  await expectNoAxeViolations(page, 'finding-detail-host-control');

  // Navigate to My work (/work) -> Follow-ups tab and verify tracked root-cause follow-up.
  await page.goto(desk.origin + '/work');
  await expect(heading(page, 'My work')).toBeVisible();
  await page
    .getByRole('group', { name: 'Work sections' })
    .getByRole('button', { name: 'Follow-ups', exact: true })
    .click();

  await expect(
    page.getByRole('heading', { level: 2, name: /Root-cause remediation follow-ups/i })
  ).toBeVisible();
  const deskFollowups = page.getByRole('list', { name: /Desk remediation follow-ups/i });
  await expect(deskFollowups).toContainText(followupTitle);
  await expect(deskFollowups).toContainText(findingTitle);
  await expect(deskFollowups).toContainText('Cloudflare');
  await expect(deskFollowups.locator('[data-finding-status="open"]').first()).toBeVisible();

  await fits(page);
  await expectNoAxeViolations(page, 'work-followups-tab');
  assertCleanBrowser();
});

test('Runtime EDR (eBPF) tab on /cloud-posture renders seeded eBPF sensor, kernel detection, and process lineage cleanly', async ({
  page,
  desk,
}) => {
  const assertCleanBrowser = trackBrowserErrors(page);

  await desk.owner`
    select public.ensure_telemetry_partitions((now() at time zone 'UTC')::date, 2)`;

  const [asset] = await desk.owner<{ id: string }[]>`
    insert into assets (key, kind, name)
    values ('repo:northwind/ledger-api', 'repo', 'northwind/ledger-api')
    returning id`;
  if (!asset) throw new Error('EDR asset fixture failed');

  const [finding] = await desk.owner<{ id: string }[]>`
    insert into findings (
      asset_id, fingerprint, source, rule_id, severity, title, status, first_seen_at, last_seen_at
    )
    values (
      ${asset.id}::uuid,
      'fp-northwind-edr-link-001',
      'scanner',
      'opengrep:command-injection',
      'high',
      'Command execution risk in Northwind Ledger API container',
      'open',
      now() - interval '1 day',
      now()
    )
    returning id`;
  if (!finding) throw new Error('EDR finding fixture failed');

  const [sensor] = await desk.owner<{ id: string }[]>`
    insert into edr_sensors (
      sensor_key, producer, hostname, os_kernel, arch, sensor_version, status,
      ebpf_programs, events_ingested, events_dropped, labels, last_heartbeat_at
    )
    values (
      'northwind-ebpf-node-01',
      'panoptes_ebpf',
      'ledger-api-01.example.com',
      '6.8.0-45-generic',
      'amd64',
      '2.0.0',
      'online',
      array['sched_process_exec', 'tcp_v4_connect', 'sys_enter_ptrace', 'sys_enter_bpf'],
      4250,
      0,
      ${desk.owner.json({
        cluster: 'northwind-prod',
        events_deduped: 180,
        dedup_window_ms: 2000,
      })}::jsonb,
      now()
    )
    returning id`;
  if (!sensor) throw new Error('EDR sensor fixture failed');

  const detectionTitle = 'Northwind API worker spawned interactive shell';
  await desk.owner`
    insert into edr_detections (
      fingerprint, rule_id, sensor_id, hostname, container_id, image_digest,
      severity, status, title, summary, mitre_techniques, process_chain,
      runtime_evidence, event_count, linked_finding_id, first_seen_at, last_seen_at
    )
    values (
      'edr_northwind_e2e_shell_001',
      'edr:web_server_spawned_shell',
      ${sensor.id}::uuid,
      'ledger-api-01.example.com',
      'ctr-northwind-api-01',
      ${'sha256:' + 'a'.repeat(64)},
      'critical',
      'open',
      ${detectionTitle},
      'Synthetic kernel tracepoint captured nginx worker spawning sh inside the Northwind Ledger API container.',
      array['T1059.004', 'T1190'],
      ${desk.owner.json([
        {
          pid: 1024,
          ppid: 1,
          uid: 33,
          comm: 'nginx',
          exe: '/usr/sbin/nginx',
          cmdline: 'nginx: worker process',
        },
        {
          pid: 4812,
          ppid: 1024,
          uid: 0,
          comm: 'sh',
          exe: '/bin/sh',
          cmdline: '/bin/sh -c id',
        },
      ])}::jsonb,
      ${desk.owner.json({
        producer: 'panoptes_ebpf',
        event_kind: 'process_exec',
        pid: 4812,
        ppid: 1024,
        uid: 0,
        comm: 'sh',
      })}::jsonb,
      3,
      ${finding.id}::uuid,
      now() - interval '15 minutes',
      now() - interval '2 minutes'
    )`;

  await page.goto(desk.origin + '/cloud-posture');
  await expect(heading(page, 'Cloud & K8s posture')).toBeVisible();

  await page
    .getByRole('group', { name: 'Cloud posture views' })
    .getByRole('button', { name: 'Runtime EDR (eBPF)', exact: true })
    .click();

  const edr = page
    .locator('[data-testid="edr-workspace"], section[aria-label*="Runtime EDR"]')
    .first();
  await expect(edr).toBeVisible();

  // Seeded kernel detection row and process lineage tree render in Runtime detections.
  await expect(edr.getByText(detectionTitle).first()).toBeVisible();
  await expect(edr.getByText('edr:web_server_spawned_shell').first()).toBeVisible();
  await expect(edr.getByText('ledger-api-01.example.com').first()).toBeVisible();
  await expect(edr.getByText(/Process lineage/i).first()).toBeVisible();
  await expect(edr.getByText('/usr/sbin/nginx').first()).toBeVisible();
  await expect(edr.getByText('/bin/sh -c id').first()).toBeVisible();
  await expect(edr.getByText('T1059.004').first()).toBeVisible();
  await expect(edr.getByRole('link', { name: /Linked finding/i }).first()).toBeVisible();

  await expectNoAxeViolations(page, 'cloud-posture-edr-detections');
  await fits(page);

  // Switch to Sensors fleet and verify seeded eBPF sensor renders cleanly.
  await edr.getByRole('button', { name: /Sensors fleet/i }).click();
  const sensorTable = edr.locator('tbody');
  await expect(sensorTable.getByText('northwind-ebpf-node-01').first()).toBeVisible();
  await expect(sensorTable.getByText('ledger-api-01.example.com').first()).toBeVisible();
  await expect(sensorTable.getByText('6.8.0-45-generic').first()).toBeVisible();
  await expect(sensorTable.getByText('Panoptes eBPF').first()).toBeVisible();
  await expect(sensorTable.getByText('sched_process_exec').first()).toBeVisible();

  await expectNoAxeViolations(page, 'cloud-posture-edr-sensors');
  await fits(page);
  assertCleanBrowser();
});

test('SIEM tab on /events renders seeded SIEM events, hourly rollups, IOCs, correlation rules, and cross-layer attack stories cleanly', async ({
  page,
  desk,
}) => {
  const assertCleanBrowser = trackBrowserErrors(page);
  const ctx = adminCtx(desk);

  // Seed IOC, custom zero-regex correlation rule, and normalized SIEM events via capabilities.
  await invoke(ctx, 'siem.ioc_upsert', {
    ioc_type: 'ip',
    ioc_value: '203.0.113.77',
    severity: 'critical',
    confidence: 95,
    source: 'northwind-threat-intel',
    description: 'Synthetic Northwind edge scanner source IP',
    tags: ['edge', 'scanner'],
  });

  await invoke(ctx, 'siem.rule_save', {
    rule_key: 'custom:northwind_waf_block',
    title: 'Northwind WAF SQLi block hit',
    description:
      'Detects blocked Northwind edge WAF requests matching the temporary mitigation rule.',
    severity: 'high',
    enabled: true,
    mitre_techniques: ['T1190'],
    definition: {
      mode: 'single',
      where: [
        { field: 'source_type', equals: 'waf_http' },
        { field: 'waf_rule_id', equals: 'cf-northwind-sqli-01' },
      ],
    },
  });

  const nowMs = Date.now();
  const wafRecord = {
    RayID: 'northwind-ray-20260001',
    EdgeStartTimestamp: new Date(nowMs - 180_000).toISOString(),
    ClientIP: '203.0.113.77',
    ClientRequestHost: 'edge-api-01.example.com',
    ClientRequestMethod: 'GET',
    ClientRequestURI: '/api/v1/ledger/orders?order_id=1042',
    EdgeResponseStatus: 403,
    FirewallMatchesActions: ['block'],
    FirewallMatchesRuleIDs: ['cf-northwind-sqli-01'],
    ClientRequestUserAgent: 'NorthwindProbe/1.0',
  };
  const cloudAuditRecord = {
    eventTime: new Date(nowMs - 120_000).toISOString(),
    eventSource: 'iam.amazonaws.com',
    eventName: 'CreateAccessKey',
    awsRegion: 'us-east-1',
    sourceIPAddress: '203.0.113.77',
    userIdentity: { arn: 'arn:aws:iam::111122223333:user/northwind-svc' },
    requestParameters: { userName: 'northwind-deploy' },
  };

  await invoke(ctx, 'siem.ingest', {
    format: 'auto',
    source_name: 'northwind-edge-waf',
    records: [wafRecord, cloudAuditRecord],
  });

  // Seed a matching open eBPF EDR detection on the exact same host to correlate a cross-layer attack story.
  const edrStoryTitle = 'Runtime shell execution on Northwind edge API';
  await desk.owner`
    insert into edr_detections (
      fingerprint, rule_id, hostname, severity, status, title, summary,
      mitre_techniques, process_chain, runtime_evidence, event_count,
      first_seen_at, last_seen_at
    )
    values (
      'edr_northwind_story_pivot_001',
      'edr:web_server_spawned_shell',
      'edge-api-01.example.com',
      'high',
      'open',
      ${edrStoryTitle},
      'Synthetic runtime detection sharing host pivot with blocked edge WAF telemetry.',
      array['T1059.004'],
      ${desk.owner.json([
        {
          pid: 900,
          ppid: 1,
          uid: 1000,
          comm: 'node',
          exe: '/usr/bin/node',
          cmdline: 'node server.js',
        },
        {
          pid: 940,
          ppid: 900,
          uid: 1000,
          comm: 'sh',
          exe: '/bin/sh',
          cmdline: '/bin/sh -c whoami',
        },
      ])}::jsonb,
      ${desk.owner.json({
        producer: 'panoptes_ebpf',
        event_kind: 'process_exec',
        pid: 940,
        ppid: 900,
        uid: 1000,
        comm: 'sh',
      })}::jsonb,
      1,
      now() - interval '2 minutes',
      now() - interval '1 minute'
    )`;

  await page.goto(desk.origin + '/events');
  await expect(heading(page, 'Events')).toBeVisible();

  await page
    .getByRole('group', { name: 'Event view' })
    .getByRole('button', { name: 'SIEM', exact: true })
    .click();

  const siem = page.locator('[data-testid="siem-workspace"], section[aria-label*="SIEM"]').first();
  await expect(siem).toBeVisible();

  // 1. Log explorer: verify seeded SIEM event renders.
  await expect(siem.getByText('cf-northwind-sqli-01').first()).toBeVisible();
  await expect(siem.getByText('edge-api-01.example.com').first()).toBeVisible();
  await expect(siem.getByText('203.0.113.77').first()).toBeVisible();
  await expect(siem.getByText('northwind-edge-waf').first()).toBeVisible();
  await expectNoAxeViolations(page, 'events-siem-explorer');
  await fits(page);

  // 2. Rollups & volume: verify hourly rollups and per-source breakdown render.
  await siem.getByRole('button', { name: /Rollups & volume/i }).click();
  await expect(siem.getByRole('heading', { name: /Volume by source/i })).toBeVisible();
  await expect(siem.getByText('northwind-edge-waf').first()).toBeVisible();
  await expect(siem.getByRole('heading', { name: /Hourly ingestion rollups/i })).toBeVisible();
  await expect(
    siem
      .getByRole('table', { name: /SIEM hourly volume summary/i })
      .locator('tbody tr')
      .first()
  ).toBeVisible();
  await expect(siem.getByText('No hourly buckets available for this time window.')).toBeHidden();
  await expectNoAxeViolations(page, 'events-siem-rollups');
  await fits(page);

  // 3. IOCs: verify seeded threat-intel IOC renders.
  await siem.getByRole('button', { name: /^IOCs/i }).click();
  const iocBody = siem.locator('tbody');
  await expect(iocBody.getByText('203.0.113.77').first()).toBeVisible();
  await expect(iocBody.getByText('northwind-threat-intel').first()).toBeVisible();
  await expect(iocBody.getByText('Active', { exact: true }).first()).toBeVisible();
  await expectNoAxeViolations(page, 'events-siem-iocs');
  await fits(page);

  await iocBody.getByRole('button', { name: 'Check activity' }).first().click();
  const activity = page.getByRole('dialog', { name: 'Is this indicator still active?' });
  await expect(activity.getByText('203.0.113.77')).toBeVisible();
  await expect(activity.getByRole('list', { name: 'Hosts' }).getByRole('listitem')).not.toHaveCount(
    0
  );
  await expectNoAxeViolations(page, 'events-siem-ioc-activity');
  await fits(page);
  await activity.getByRole('button', { name: 'Close' }).click();
  await expect(activity).toBeHidden();

  // 4. Correlation rules: verify seeded custom rule and built-in rules render.
  await siem.getByRole('button', { name: /Correlation rules/i }).click();
  const rulesBody = siem.locator('tbody');
  await expect(rulesBody.getByText('Northwind WAF SQLi block hit').first()).toBeVisible();
  await expect(rulesBody.getByText('custom:northwind_waf_block').first()).toBeVisible();
  await expect(rulesBody.getByText('Built-in', { exact: true }).first()).toBeVisible();
  await expect(rulesBody.getByText('Custom', { exact: true }).first()).toBeVisible();
  await expectNoAxeViolations(page, 'events-siem-rules');
  await fits(page);

  const secretRule = rulesBody.getByRole('row').filter({ hasText: 'siem:k8s_secret_list_read' });
  const openExclusions = secretRule.getByRole('button', { name: 'Exclusions' });
  const exclusions = page.getByRole('dialog', { name: 'Exclusions' });
  const accounts = exclusions.getByLabel('Accounts, programs and addresses');
  const saveExclusions = exclusions.getByRole('button', { name: 'Save exclusions' });
  const kept = 'system:apiserver kube-apiserver/';
  const added = 'system:serviceaccount:cert-manager:* cert-manager/';
  await openExclusions.click();
  await expect(accounts).toHaveValue(/^system:apiserver kube-apiserver\/\n/);
  await expectNoAxeViolations(page, 'events-siem-rule-exclusions');
  await accounts.fill('* curl/');
  await saveExclusions.click();
  await expect(exclusions.getByRole('alert')).toHaveText('Check this line: * curl/');
  await accounts.fill(`${kept}\n${added}`);
  await saveExclusions.click();
  await expect(exclusions).toBeHidden();
  await openExclusions.click();
  await expect(accounts).toHaveValue(`${kept}\n${added}`);
  await exclusions.getByRole('button', { name: 'Cancel' }).click();
  await expect(openExclusions).toBeFocused();
  await expect(secretRule.getByText('Enabled', { exact: true })).toBeVisible();

  // 5. Cross-layer attack stories: verify unified SIEM + eBPF EDR kill-chain story renders.
  await siem.getByRole('button', { name: /Attack stories/i }).click();
  const story = siem.locator('article[aria-label="Correlated attack story"]').first();
  await expect(story).toBeVisible();
  await expect(story).toContainText('host:edge-api-01.example.com');
  await expect(story).toContainText(edrStoryTitle);
  await expect(story).toContainText(/Temporary mitigation/i);
  await expect(story).toContainText(/Root-cause remediation/i);
  await expectNoAxeViolations(page, 'events-siem-stories');
  await fits(page);

  assertCleanBrowser();
});

test('a rule changed by someone else is not overwritten from an open page', async ({
  page,
  desk,
}) => {
  await page.goto(desk.origin + '/events');
  await page
    .getByRole('group', { name: 'Event view' })
    .getByRole('button', { name: 'SIEM', exact: true })
    .click();
  await page.getByRole('button', { name: /Correlation rules/i }).click();
  const rule = page.getByRole('row').filter({ hasText: 'siem:k8s_secret_list_read' });
  const open = rule.getByRole('button', { name: 'Exclusions' });
  const dialog = page.getByRole('dialog', { name: 'Exclusions' });
  const accounts = dialog.getByLabel('Accounts, programs and addresses');
  const save = dialog.getByRole('button', { name: 'Save exclusions' });
  const enabled = async () =>
    (
      await desk.app<{ enabled: boolean }[]>`
        select enabled from siem_correlation_rules where rule_key = 'siem:k8s_secret_list_read'`
    )[0]?.enabled;
  const setEnabled = (value: boolean) =>
    desk.app`update siem_correlation_rules set enabled = ${value}
             where rule_key = 'siem:k8s_secret_list_read'`;

  await open.click();
  await accounts.fill('one a/');
  await save.click();
  await expect(dialog).toBeHidden();

  await open.click();
  await setEnabled(false);
  await accounts.fill('two b/');
  await save.click();
  await expect(dialog.getByRole('alert')).toContainText('Someone changed this rule');
  await expect(accounts).toHaveValue('two b/');
  await expect(save).toBeDisabled();
  expect(await enabled()).toBe(false);
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  await expect(rule.getByText('Paused', { exact: true })).toBeVisible();

  await open.click();
  await expect(accounts).toHaveValue('one a/');
  await accounts.fill('two b/');
  await save.click();
  await expect(dialog).toBeHidden();
  expect(await enabled()).toBe(false);

  // Saving reloads the list. The page must hold the old state before the rule changes.
  await expect(rule.getByRole('button', { name: 'Enable' })).toBeEnabled();
  await setEnabled(true);
  await rule.getByRole('button', { name: 'Enable' }).click();
  await expect(page.getByText('This changed while you were working.')).toBeVisible();
  await expect(rule.getByText('Enabled', { exact: true })).toBeVisible();
});

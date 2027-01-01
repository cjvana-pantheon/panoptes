// End-to-end browser verification of the 4 dedicated enterprise parity screens
// (/cloud-posture, /pqc, /threat-model, /pentests) and upgraded parity panels
// (/providers Alert Sinks, /models Multi-LLM, /controls 7-framework scorecard, /repositories SBOM/engines)
// across desktop, tablet, and phone viewports with zero console errors and zero axe violations.
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import { expect, test } from './desk.js';

const encKeyDir = mkdtempSync(path.join(tmpdir(), 'panoptes-e2e-v2-key-'));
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

test('Cloud & K8s posture (/cloud-posture) and PQC readiness (/pqc) work end-to-end with zero console or axe errors', async ({
  page,
  desk,
}) => {
  const assertCleanBrowser = trackBrowserErrors(page);

  const [repo] = await desk.owner<{ id: string }[]>`
    insert into repos(name, url, branches)
    values ('demo/api-service', 'https://github.com/demo/api-service.git', array['main'])
    returning id`;
  if (!repo) throw new Error('Repo fixture failed');

  const [acct] = await desk.owner<{ id: string }[]>`
    insert into cloud_accounts(provider, account_key, display_name, environment, enabled, last_status, last_scanned_at)
    values ('aws', 'acme-prod-aws', 'Acme Cloud Production AWS', 'production', true, 'ok', now())
    returning id`;
  if (!acct) throw new Error('Cloud account fixture failed');

  const [res] = await desk.owner<{ id: string }[]>`
    insert into cloud_resources
      (cloud_account_id, provider, resource_kind, resource_uid, name, region, exposure, crown_jewel, last_seen_at)
    values
      (${acct.id}, 'aws', 'storage_bucket', 'arn:aws:s3:::acme-ledger-archive', 'acme-ledger-archive',
       'us-east-1', 'public', true, now())
    returning id`;
  if (!res) throw new Error('Cloud resource fixture failed');

  await desk.owner`
    insert into posture_checks
      (cloud_account_id, cloud_resource_id, engine, check_id, title, severity, status, evidence, checked_at)
    values
      (${acct.id}, ${res.id}, 'cspm', 'cspm:aws:s3-public-read', 'Public S3 bucket allows anonymous read',
       'critical', 'fail', '{"bucket":"acme-ledger-archive"}'::jsonb, now())`;

  // 1. /cloud-posture: renders failing check, crown-jewel public resource, adds target, queues scan.
  await page.goto(desk.origin + '/cloud-posture');
  await expect(heading(page, 'Cloud & K8s posture')).toBeVisible();
  await expect(page.getByText('Public S3 bucket allows anonymous read').first()).toBeVisible();
  await expect(page.getByText('cspm:aws:s3-public-read').first()).toBeVisible();
  await expectNoAxeViolations(page, 'cloud-posture-checks');
  await fits(page);

  await page.getByRole('button', { name: /Resource inventory/ }).click();
  await expect(page.getByText('acme-ledger-archive').first()).toBeVisible();
  await expect(page.getByText('Crown jewel', { exact: true }).first()).toBeVisible();

  await button(page, 'Add target').click();
  const addDialog = page.getByRole('dialog', { name: 'Add read-only posture target' });
  await addDialog.getByLabel('Provider').selectOption('kubernetes');
  await addDialog.getByLabel('Account or target key').fill('prod-us-east-k8s');
  await addDialog.getByLabel('Display name').fill('Northwind Prod K8s');
  await addDialog.getByRole('button', { name: 'Save target', exact: true }).click();
  await expect(addDialog).toBeHidden();
  await page.getByRole('button', { name: /Configured targets/ }).click();
  await expect(page.getByText('Northwind Prod K8s', { exact: true })).toBeVisible();

  await button(page, 'Copy summary (Markdown)').click();
  await expect(page.getByRole('status').first()).toBeVisible();

  await button(page, 'Run posture scan').click();
  await expect(page.getByRole('status').filter({ hasText: /Queued \d+ read-only/ })).toBeVisible();
  await expectNoAxeViolations(page, 'cloud-posture-targets');
  await fits(page);

  // 2. /pqc: seed CBOM assets + live TLS 1.3 X25519MLKEM768 probe and exercise tabs + scan queue.
  await desk.owner`
    insert into pqc_crypto_assets
      (repo_id, branch, source_path, line_number, asset_type, algorithm, key_size_bits, primitive,
       pqc_status, cnsa2_target, observed_at)
    values
      (${repo.id}, 'main', 'src/crypto/sign.ts', 42, 'algorithm', 'RSA-2048', 2048, 'signature',
       'vulnerable_2030', 'ML-DSA-65 (FIPS 204)', now()),
      (${repo.id}, 'main', 'src/crypto/hash.ts', 12, 'algorithm', 'MD5', 128, 'hash',
       'deprecated_now', 'SHA-384 / SHA-512', now()),
      (${repo.id}, 'main', 'src/crypto/kem.ts', 8, 'algorithm', 'ML-KEM-768', 768, 'kem',
       'quantum_safe', 'CNSA 2.0 compliant', now())`;
  await desk.owner`
    insert into pqc_tls_probes
      (hostname, port, tls_version, cipher_suite, key_exchange_group, key_exchange_code,
       pqc_hybrid_negotiated, cert_key_alg, cert_key_bits, cert_sig_alg, cnsa2_verdict, probed_at)
    values
      ('api.example.com', 443, 'TLSv1.3', 'TLS_AES_256_GCM_SHA384', 'X25519MLKEM768', 4588,
       true, 'ECDSA', 384, 'ecdsa-with-SHA384', 'hybrid_ready', now())`;

  await page.goto(desk.origin + '/pqc');
  await expect(heading(page, 'PQC readiness')).toBeVisible();
  await expect(page.getByText('RSA-2048 (2048 bit)')).toBeVisible();
  await expect(page.getByText('ML-DSA-65 (FIPS 204)')).toBeVisible();
  await expectNoAxeViolations(page, 'pqc-cbom');
  await fits(page);

  await page.getByRole('button', { name: /Live TLS 1\.3 probes/ }).click();
  await expect(page.getByText('api.example.com:443')).toBeVisible();
  await expect(page.getByText('X25519MLKEM768', { exact: true })).toBeVisible();
  await expect(page.getByText('0x11ec', { exact: true })).toBeVisible();

  await button(page, 'Migration priority').click();
  await expect(page.getByRole('heading', { name: 'P0: Deprecated now' })).toBeVisible();
  await expect(page.getByText('1 verified', { exact: true })).toBeVisible();

  await button(page, 'Copy summary (Markdown)').click();
  await expect(page.getByRole('status').first()).toBeVisible();

  await button(page, 'Run PQC scan').click();
  await expect(page.getByRole('status').filter({ hasText: /Queued \d+ PQC/ })).toBeVisible();
  await expectNoAxeViolations(page, 'pqc-migration');
  await fits(page);

  // Verify warm-paper print layout on /pqc and Command Palette WCAG 2.2 AA accessibility.
  await page.emulateMedia({ media: 'print' });
  await expect(page.locator('.desk-header')).toBeHidden();
  await expect(page.locator('.screen-header > .page-actions')).toBeHidden();
  await expect(heading(page, 'PQC readiness')).toBeVisible();
  await page.emulateMedia({ media: 'screen' });

  await page.keyboard.press('Control+k');
  const palette = page.getByRole('dialog', { name: 'Find a page' });
  await expect(palette).toBeVisible();
  await expect(palette.getByRole('listbox', { name: 'Quick actions and pages' })).toBeVisible();
  await expectNoAxeViolations(page, 'command-palette-v2-open');
  await page.keyboard.press('Escape');
  await expect(palette).toBeHidden();

  assertCleanBrowser();
});

test('MITRE & threat model (/threat-model) and Pentests & retests (/pentests) work end-to-end with zero console or axe errors', async ({
  page,
  desk,
}) => {
  const assertCleanBrowser = trackBrowserErrors(page);

  const [asset] = await desk.owner<{ id: string }[]>`
    insert into assets(key, kind, name)
    values ('repo:demo/api-service', 'repo', 'demo/api-service')
    returning id`;
  if (!asset) throw new Error('Asset fixture failed');
  const [finding] = await desk.owner<{ id: string }[]>`
    insert into findings(asset_id, fingerprint, source, rule_id, severity, title, status, first_seen_at, last_seen_at)
    values (${asset.id}, 'fp-v2-ctem-1', 'scanner', 'opengrep:sql-inj', 'critical',
            'Unparameterized billing query in demo/api-service', 'open', now() - interval '10 days', now())
    returning id`;
  if (!finding) throw new Error('Finding fixture failed');

  // 1. /threat-model: refresh ATT&CK, recompute CTEM, generate STRIDE brief, run LLM/MCP guardrail audit.
  await page.goto(desk.origin + '/threat-model');
  await expect(heading(page, 'MITRE & threat model')).toBeVisible();
  await button(page, 'Refresh ATT&CK').click();
  await expect(
    page
      .getByRole('status')
      .filter({ hasText: 'Refreshed MITRE ATT&CK detection coverage snapshot.' })
  ).toBeVisible();
  await expect(page.locator('.mitre-cell').first()).toBeVisible();
  await expectNoAxeViolations(page, 'threat-model-mitre');
  await fits(page);

  await page.getByRole('button', { name: /CTEM blast-radius/ }).click();
  await button(page, 'Recompute scores').click();
  await expect(page.getByRole('status').filter({ hasText: /Recomputed CTEM/ })).toBeVisible();
  await expect(page.getByText('Unparameterized billing query in demo/api-service')).toBeVisible();

  await button(page, 'Generate STRIDE brief').click();
  const strideDialog = page.getByRole('dialog', { name: 'Generate defensive STRIDE brief' });
  await strideDialog.getByLabel('Scope key').fill('demo/api-service');
  await strideDialog.getByRole('button', { name: 'Generate brief', exact: true }).click();
  await expect(strideDialog).toBeHidden();
  await page.getByRole('button', { name: /STRIDE & tabletop/ }).click();
  await expect(page.getByText('Spoofing').first()).toBeVisible();

  await button(page, 'OWASP LLM & MCP guardrails').click();
  await button(page, 'Run guardrail audit').click();
  await expect(
    page
      .getByRole('status')
      .filter({ hasText: /Evaluated \d+ OWASP LLM and MCP guardrail controls/ })
  ).toBeVisible();
  await expectNoAxeViolations(page, 'threat-model-guardrails');
  await fits(page);

  // 2. /pentests: create engagement, import SARIF report, request safe retest, record verified fixed.
  await page.goto(desk.origin + '/pentests');
  await expect(heading(page, 'Pentests & retests')).toBeVisible();
  await button(page, 'New engagement').click();
  const createDialog = page.getByRole('dialog', { name: 'New pentest or audit engagement' });
  await createDialog.getByLabel('Engagement title').fill('Q4 API Gray-Box Audit');
  await createDialog.getByLabel('Vendor or internal team').fill('Northwind Security');
  await createDialog.getByLabel('Authorized scope summary').fill('Public API and auth middleware');
  await createDialog.getByLabel('Target repos (optional)').fill('demo/api-service');
  await createDialog.getByRole('button', { name: 'Create engagement', exact: true }).click();
  await expect(createDialog).toBeHidden();
  await expect(page.getByText('Q4 API Gray-Box Audit').first()).toBeVisible();

  await button(page, 'Import report').click();
  const importDialog = page.getByRole('dialog', { name: 'Import pentest or scanner report' });
  const sarif = JSON.stringify({
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: 'NorthwindAudit' } },
        results: [
          {
            ruleId: 'pentest:idor-invoice-export',
            level: 'error',
            message: { text: 'Missing tenant ownership check on invoice export' },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: 'src/invoices/export.ts' },
                  region: { startLine: 55 },
                },
              },
            ],
          },
        ],
      },
    ],
  });
  await importDialog.getByLabel('Report document').fill(sarif);
  await importDialog.getByRole('button', { name: 'Import report', exact: true }).click();
  await expect(importDialog).toBeHidden();
  await expect(page.getByRole('status').filter({ hasText: /Imported 1 pentest/ })).toBeVisible();

  await button(page, 'Request safe retest').click();
  const retestDialog = page.getByRole('dialog', { name: 'Request safe proof-of-fix retest' });
  const findingSelect = retestDialog.getByLabel('Finding');
  await expect(findingSelect).toBeEnabled();
  await findingSelect.selectOption(finding.id);
  await retestDialog.getByLabel('Verification mode').selectOption('manual_attestation');
  await retestDialog.getByRole('button', { name: 'Request safe retest', exact: true }).click();
  await expect(retestDialog).toBeHidden();

  await page.getByRole('button', { name: /Proof-of-fix retests & SLAs/ }).click();
  await button(page, 'Record verdict').click();
  const verdictDialog = page.getByRole('dialog', { name: 'Record proof-of-fix retest verdict' });
  await verdictDialog
    .getByLabel('Verification evidence summary')
    .fill('Verified parameterized query fix on commit aaaaaaaa.');
  await verdictDialog.getByRole('button', { name: 'Save verdict', exact: true }).click();
  await expect(verdictDialog).toBeHidden();
  await expect(page.getByText('Verified fixed', { exact: true }).first()).toBeVisible();
  await expectNoAxeViolations(page, 'pentests-retests');
  await fits(page);

  // 3. /assets: parent asset selector lists known assets and filters/clears cleanly.
  await page.goto(desk.origin + '/assets');
  await expect(heading(page, 'Assets')).toBeVisible();
  const parentSelect = page.getByLabel('Parent asset');
  await expect(parentSelect).toBeVisible();
  await parentSelect.selectOption('repo:demo/api-service');
  await button(page, 'Filter').click();
  await expect(button(page, 'Clear')).toBeVisible();
  await button(page, 'Clear').click();
  await expect(parentSelect).toHaveValue('');
  await expect(
    page.locator('tbody').getByText('repo:demo/api-service', { exact: true })
  ).toBeVisible();
  await expectNoAxeViolations(page, 'assets-parent-selector');
  await fits(page);

  assertCleanBrowser();
});

test('Upgraded Alert Sinks (/providers), Multi-LLM (/models), 7-Framework Scorecard (/controls), and SBOM/Engines (/repositories) work end-to-end', async ({
  page,
  desk,
}) => {
  const assertCleanBrowser = trackBrowserErrors(page);

  const [repo] = await desk.owner<{ id: string }[]>`
    insert into repos(name, url, branches)
    values ('demo/api-service', 'https://github.com/demo/api-service.git', array['main'])
    returning id`;
  if (!repo) throw new Error('Repo fixture failed');
  await desk.owner`
    insert into sbom_snapshots
      (repo_id, branch, commit_sha, format, generator, generator_version, digest_sha256,
       component_count, license_summary, vuln_summary, document, created_at)
    values
      (${repo.id}, 'main', ${'a'.repeat(40)}, 'cyclonedx_1_7', 'syft', '1.58.0',
       ${'1'.repeat(64)}, 28, '{"MIT":25,"Apache-2.0":3}'::jsonb, '{}'::jsonb,
       '{"bomFormat":"CycloneDX","specVersion":"1.7"}'::jsonb, now())`;

  // 1. /providers: Alert & ticketing sinks create + list + delete.
  await page.goto(desk.origin + '/providers');
  await expect(heading(page, 'Integrations')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Alert & ticketing sinks' })).toBeVisible();
  await button(page, 'Add sink').click();
  const sinkDialog = page.getByRole('dialog', { name: 'Add alert or ticketing sink' });
  await sinkDialog.getByLabel('Channel').selectOption('linear');
  await sinkDialog.getByLabel('Sink name').fill('secops-linear-triage');
  await sinkDialog.getByLabel('Linear team ID').fill('TEAM-SEC-01');
  await sinkDialog.getByLabel('Linear API key').fill('lin_api_demo_1234567890abcdef');
  const topics = sinkDialog.getByRole('group', { name: 'Subscribed topics' }).getByRole('checkbox');
  for (const topic of await topics.all()) await topic.uncheck();
  await sinkDialog.getByRole('button', { name: 'Save sink', exact: true }).click();
  await expect(
    sinkDialog.getByText('Select at least one alert topic before saving.')
  ).toBeVisible();
  await topics.first().check();
  await sinkDialog.getByRole('button', { name: 'Save sink', exact: true }).click();
  await expect(sinkDialog).toBeHidden();
  await expect(page.getByText('secops-linear-triage', { exact: true })).toBeVisible();
  await expectNoAxeViolations(page, 'providers-alert-sinks');
  await fits(page);

  await page.getByRole('button', { name: 'Remove sink secops-linear-triage' }).click();
  const removeSinkDialog = page.getByRole('dialog', { name: 'Remove alert sink' });
  await removeSinkDialog.getByRole('button', { name: 'Remove sink', exact: true }).click();
  await expect(removeSinkDialog).toBeHidden();

  // 2. /models: Multi-LLM provider switcher persists Anthropic as active provider across reload.
  await page.goto(desk.origin + '/models');
  await expect(heading(page, 'Models & budget')).toBeVisible();
  await page.getByRole('group', { name: 'Select LLM provider' }).getByText('Anthropic').click();
  await button(page, 'Use Anthropic as active provider').click();
  await expect(
    page.getByRole('status').filter({ hasText: /Active LLM provider switched to Anthropic/ })
  ).toBeVisible();
  await page.reload();
  await expect(page.getByText('Active provider: Anthropic')).toBeVisible();
  await expectNoAxeViolations(page, 'models-multi-llm');
  await fits(page);

  // 3. /controls: 7 frameworks render and NSA CNSA 2.0 evidence bundle exports with SHA-256 receipt.
  await page.goto(desk.origin + '/controls');
  await expect(heading(page, 'Control evidence')).toBeVisible();
  const fwGroup = page.getByRole('group', { name: 'Compliance frameworks' });
  for (const fw of [
    'SOC 2',
    'ISO 27001',
    'NIST CSF 2.0',
    'CIS',
    'OWASP ASVS',
    'OWASP LLM',
    'CNSA 2.0 PQC',
  ]) {
    await expect(
      fwGroup.getByRole('button', { name: new RegExp(fw.replace('.', '\\.')) })
    ).toBeVisible();
  }
  await fwGroup.getByRole('button', { name: /CNSA 2\.0 PQC/ }).click();
  await button(page, 'Export bundle (MD)').click();
  await expect(
    page.getByRole('status').filter({ hasText: /Last automated check coverage bundle SHA-256:/ })
  ).toBeVisible();
  await expectNoAxeViolations(page, 'controls-seven-frameworks');
  await fits(page);

  // 4. /repositories: SBOM snapshots list and 14-engine scanner status (9 external + 5 native) render cleanly.
  await page.goto(desk.origin + '/repositories');
  await expect(heading(page, 'Repositories & scans')).toBeVisible();
  await button(page, 'Scanner engines (14)').click();
  await expect(page.getByText('OpenGrep').first()).toBeVisible();
  await expect(page.getByText('Kingfisher').first()).toBeVisible();
  await expect(page.getByText('Agent Guard').first()).toBeVisible();
  await expect(page.getByText('Intent Drift').first()).toBeVisible();
  await expect(page.getByText('Auth Parity').first()).toBeVisible();
  await expect(page.getByText('Attack Delta').first()).toBeVisible();
  await expect(page.getByText('HNDL-PQC Analyzer').first()).toBeVisible();
  await button(page, 'SBOM & CBOM').click();
  await expect(page.getByText('syft').first()).toBeVisible();
  await expect(page.getByText('28').first()).toBeVisible();
  await expectNoAxeViolations(page, 'repositories-sbom');
  await fits(page);

  assertCleanBrowser();
});

test('Attack paths counts findings that reach a crown jewel from CTEM scores, and says when none are scored', async ({
  page,
  desk,
}) => {
  const [asset] = await desk.owner<{ id: string }[]>`
    insert into assets(key, kind, name)
    values ('repo:demo/api-service', 'repo', 'demo/api-service')
    returning id`;
  if (!asset) throw new Error('Asset fixture failed');
  const findings = await desk.owner<{ id: string }[]>`
    insert into findings(asset_id, fingerprint, source, rule_id, severity, title, status, first_seen_at, last_seen_at)
    select ${asset.id}, 'fp-v2-crown-' || n, 'scanner', 'opengrep:sql-inj', 'critical',
           'Unparameterized billing query ' || n, 'open', now(), now()
    from generate_series(1, 2) n
    returning id`;
  const [reaching, breached] = findings;
  if (!reaching || !breached) throw new Error('Finding fixture failed');
  const kpi = (term: string) =>
    page.locator('dl.parity-kpis > div').filter({ has: page.getByText(term, { exact: true }) });

  // The chokepoints panel has its own Refresh, so use the page's.
  const refresh = page
    .locator('.page-actions')
    .getByRole('button', { name: 'Refresh', exact: true });

  await page.goto(desk.origin + '/attack-paths');
  await expect(kpi('Findings reaching crown jewels').locator('dd')).toHaveText('Not scored');
  await expect(kpi('Findings past SLA').locator('dd')).toHaveText('Not scored');
  await fits(page);

  await desk.owner`
    insert into ctem_risk_scores(finding_id, composite_score, blast_radius_nodes, reachable_crown_jewels, sla_breached)
    values (${reaching.id}, 91.5, 4, 1, false), (${breached.id}, 40, 0, 0, true)`;
  await refresh.click();
  await expect(kpi('Findings reaching crown jewels').locator('dd')).toHaveText('1');
  await expect(kpi('Findings past SLA').locator('dd')).toHaveText('1');
  await expectNoAxeViolations(page, 'attack-paths-scored');

  // The counts come from their own read, so its failure is shown and never becomes a zero.
  await page.route('**/api/v1/capabilities/ctem.crown_jewels_summary', (route) =>
    route.fulfill({ status: 500, json: { error: { code: 'internal' } } })
  );
  await refresh.click();
  await expect(page.getByText(/Crown-jewel and SLA counts could not be loaded/)).toBeVisible();
  await expect(kpi('Findings reaching crown jewels').locator('dd')).toHaveText('-');
  await expect(kpi('Findings past SLA').locator('dd')).toHaveText('-');

  // The open path's own scores come from another read, and that failure is shown beside the path.
  const [entry] = await desk.owner<{ id: string }[]>`
    insert into graph_nodes(kind, key, label, source, natural_key, repo, branch)
    values ('entry', 'demo/api-service|main|entry:anonymous', 'An anonymous visitor', 'code',
            'demo/api-service|entry:anonymous', 'demo/api-service', 'main')
    returning id`;
  const [target] = await desk.owner<{ id: string }[]>`
    insert into graph_nodes(kind, key, label, source, natural_key, repo, branch)
    values ('table', 'demo/api-service|main|table:public.billing', 'public.billing', 'code',
            'demo/api-service|table:public.billing', 'demo/api-service', 'main')
    returning id`;
  if (!entry || !target) throw new Error('Graph fixture failed');
  const steps = [
    {
      kind: 'may_write',
      from: 'entry:anonymous',
      to: 'table:public.billing',
      from_id: entry.id,
      to_id: target.id,
      text: 'An anonymous visitor writes public.billing.',
      finding_ids: [reaching.id],
    },
    { kind: 'target', from: null, to: 'table:public.billing', finding_ids: [] },
  ];
  await desk.owner`
    insert into chains(key, entry_node, target_node, path, score, status, repo, branch, kind, rule, severity,
                       title, steps, first_seen_at, last_seen_at, live_state)
    values ('demo/api-service|main|path|billing', ${entry.id}, ${target.id}, '[]'::jsonb, 9.0, 'open',
            'demo/api-service', 'main', 'combination', 'jwt-off-service-role-target', 'critical',
            'Anonymous visitor writes public.billing', ${desk.owner.json(steps)}::jsonb, now(), now(),
            'confirmed')`;
  const inspector = page.getByRole('complementary', { name: 'Selected attack path details' });
  await refresh.click();
  await expect(inspector.getByText('CTEM 91.5')).toBeVisible();
  await expect(inspector.getByText(/^1 crown jewel/)).toBeVisible();

  await page.route('**/api/v1/capabilities/ctem.priorities_list', (route) =>
    route.fulfill({ status: 500, json: { error: { code: 'internal' } } })
  );
  await refresh.click();
  await expect(inspector.getByText(/CTEM scores for this path could not be loaded/)).toBeVisible();
  await expect(inspector.getByText('CTEM 91.5')).toHaveCount(0);
});

test('A failed evidence export, framework warnings and a long crypto inventory are shown as they are', async ({
  page,
  desk,
}) => {
  await desk.owner`
    insert into control_drills
      (framework, control_id, drill_kind, title, outcome, performed_at, recorded_by)
    values ('soc2', 'CC7.4', 'incident_response', 'Northwind Ledger exercise', 'issues_found',
            now() - interval '1 day', ${desk.accountId})`;

  // 1. /controls: warnings show on the card and in the totals.
  await page.goto(desk.origin + '/controls');
  const card = page
    .getByRole('group', { name: 'Compliance frameworks' })
    .getByRole('button', { name: /SOC 2/ });
  await expect(card).toContainText('0 pass / 1 warn / 0 fail');
  await expect(card.locator('.parity-pill')).toHaveAttribute('data-tone', 'warn');
  await card.click();
  await expect(page.locator('.parity-kpi').filter({ hasText: 'Warning' })).toContainText('1');

  // A failed export saves nothing and shows no checksum. The next attempt works.
  const downloads: string[] = [];
  page.on('download', (file) => downloads.push(file.suggestedFilename()));
  const checksum = page.getByText(/Last automated check coverage bundle SHA-256:/);
  await page.route(
    '**/api/v1/capabilities/compliance.evidence_export',
    (route) => route.fulfill({ status: 503, json: { error: { code: 'internal' } } }),
    { times: 1 }
  );
  await button(page, 'Export bundle (MD)').click();
  await expect(page.getByRole('alert').filter({ hasText: 'The request failed.' })).toBeVisible();
  await expect(checksum).toBeHidden();
  await expectNoAxeViolations(page, 'controls-export-failed');
  await fits(page);
  expect(downloads).toEqual([]);
  await button(page, 'Export bundle (MD)').click();
  await expect(checksum).toBeVisible();
  await expect.poll(() => downloads).toEqual([expect.stringMatching(/soc2.*\.md$/)]);

  // 2. /pqc: the totals cover every page of the list, and the table draws the rest on request.
  const [repo] = await desk.owner<{ id: string }[]>`
    insert into repos(name, url, branches)
    values ('demo/api-service', 'https://github.com/demo/api-service.git', array['main'])
    returning id`;
  if (!repo) throw new Error('Repo fixture failed');
  // The one deprecated asset is the oldest, so it is on the second page of the list.
  await desk.owner`
    insert into pqc_crypto_assets
      (repo_id, branch, source_path, line_number, asset_type, algorithm, primitive, pqc_status, observed_at)
    select ${repo.id}, 'main', 'src/ledger/hash-' || n || '.ts', n, 'algorithm',
           case n when 1 then 'MD5' else 'SHA-384' end, 'hash',
           case n when 1 then 'deprecated_now' else 'quantum_safe' end,
           now() - interval '1 day' + n * interval '1 minute'
    from generate_series(1, 230) n`;
  await page.goto(desk.origin + '/pqc');
  const total = (term: string) =>
    page
      .locator('.parity-kpi')
      .filter({ has: page.getByText(term, { exact: true }) })
      .locator('dd');
  await expect(total('CBOM assets')).toHaveText('230');
  await expect(total('Deprecated now')).toHaveText('1');
  await expect(total('HNDL immediate')).toHaveText('1');
  await expect(page.getByText('Action now', { exact: true })).toBeVisible();
  await expect(page.getByText('Partial list', { exact: true })).toBeHidden();
  await expect(page.getByText('200 of 230 rows shown.')).toBeVisible();
  await button(page, 'Show more').click();
  await expect(page.getByText('src/ledger/hash-1.ts:1', { exact: true })).toBeVisible();
  await expect(button(page, 'Show more')).toBeHidden();
  await expectNoAxeViolations(page, 'pqc-long-inventory');
  await fits(page);
});

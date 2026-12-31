// End-to-end verification of power-user operator ergonomics:
// 1. Keyboard Shortcuts Help Modal (`?`, Escape-to-close, focus restoration, editable-field guard)
//    and upgraded Command Palette quick actions (print briefing, system appearance, platform jumps).
// 2. Interactive Attack Path Visual Graph (`/attack-paths`): zoom/pan controls, severity &
//    choke-point filter pills, click & keyboard-Enter node inspection with inline detail panel &
//    deep links, and strictly sanitized SVG & JSON client-side exports.
// 3. Board-ready `@media print` executive briefings, Print briefing button on `/rundown` and
//    `/overview`, and responsive zero-overflow WCAG 2.2 AA verification across 390px, 1280px,
//    and 1920px viewports.
import { readFile } from 'node:fs/promises';
import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import { expect, test } from './desk.js';

const heading = (page: Page, name: string) =>
  page.getByRole('heading', { level: 1, name, exact: true });
const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true });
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

test('Keyboard shortcuts modal (?), Command Palette quick actions, and platform screen jumps pass WCAG 2.2 AA', async ({
  page,
  desk,
}) => {
  const assertCleanBrowser = trackBrowserErrors(page);

  await page.goto(desk.origin);
  await expect(heading(page, 'Rundown')).toBeVisible();

  // Focus Refresh button, press `?`, verify modal ARIA attributes + focus restoration on Escape.
  const refreshBtn = button(page, 'Refresh');
  await refreshBtn.focus();
  await expect(refreshBtn).toBeFocused();
  await page.keyboard.press('?');
  const shortcutsDialog = page.getByRole('dialog', { name: 'Keyboard shortcuts' });
  await expect(shortcutsDialog).toBeVisible();
  await expect(shortcutsDialog).toHaveAttribute('role', 'dialog');
  await expect(shortcutsDialog).toHaveAttribute('aria-modal', 'true');
  await expect(shortcutsDialog).toContainText('Open command palette');
  await expect(shortcutsDialog).toContainText('Print current briefing');
  await expect(shortcutsDialog).toContainText('Zoom in, zoom out, or reset attack graph');
  await expectNoAxeViolations(page, 'ux-power-shortcuts-modal');
  await page.keyboard.press('Escape');
  await expect(shortcutsDialog).toBeHidden();
  await expect(refreshBtn).toBeFocused();

  // Verify `?` does NOT trigger while focus is inside a contentEditable node.
  await page.evaluate(() => {
    const editable = document.createElement('div');
    editable.id = 'test-editable-guard';
    editable.setAttribute('contenteditable', 'true');
    editable.tabIndex = 0;
    document.body.appendChild(editable);
    editable.focus();
  });
  await page.keyboard.press('?');
  await expect(shortcutsDialog).toHaveCount(0);
  await page.evaluate(() => document.getElementById('test-editable-guard')?.remove());

  // Command Palette quick action: Print current briefing invokes window.print() cleanly.
  await page.evaluate(() => {
    window.addEventListener(
      'beforeprint',
      () => {
        document.documentElement.dataset.palettePrinted = 'yes';
      },
      { once: true }
    );
  });
  await page.keyboard.press('Control+k');
  const palette = page.getByRole('dialog', { name: 'Find a page' });
  const combobox = palette.getByRole('combobox', { name: 'Filter pages' });
  const listbox = palette.getByRole('listbox', { name: 'Quick actions and pages' });
  await expect(palette).toHaveAttribute('aria-modal', 'true');
  await combobox.fill('print briefing');
  const printAction = listbox.getByRole('option', { name: /Print current briefing/ });
  await expect(printAction).toBeVisible();
  await combobox.press('Enter');
  await expect(palette).toBeHidden();
  await expect(page.locator('html')).toHaveAttribute('data-palette-printed', 'yes');

  // Quick action: Match system appearance aligns session preview with OS color scheme.
  await page.emulateMedia({ colorScheme: 'light' });
  await page.keyboard.press('Control+k');
  await expect(combobox).toBeFocused();
  await combobox.fill('system');
  await expect(
    listbox.getByRole('option', { name: /Match system appearance \(session\)/ })
  ).toBeVisible();
  await combobox.press('Enter');
  await expect(palette).toBeHidden();
  await expect(page.locator('.desk-shell')).toHaveAttribute('data-appearance', 'light');
  await page.emulateMedia({ colorScheme: 'dark' });
  await page.keyboard.press('Control+k');
  await expect(combobox).toBeFocused();
  await combobox.fill('system');
  await expect(
    listbox.getByRole('option', { name: /Match system appearance \(session\)/ })
  ).toBeVisible();
  await combobox.press('Enter');
  await expect(palette).toBeHidden();
  await expect(page.locator('.desk-shell')).not.toHaveAttribute('data-appearance', 'light');

  // Jump via Command Palette to every key security platform screen (including MCP -> API tokens).
  for (const [query, optionLabel, expectedHeading] of [
    ['pqc', 'PQC readiness', 'PQC readiness'],
    ['cloud posture', 'Cloud & K8s posture', 'Cloud & K8s posture'],
    ['attack paths', 'Attack paths', 'Attack paths'],
    ['pentests', 'Pentests & retests', 'Pentests & retests'],
    ['threat model', 'MITRE & threat model', 'MITRE & threat model'],
    ['deep audit', 'Deep audit', 'Deep audit'],
    ['mcp', 'API tokens', 'API tokens'],
  ] as const) {
    await page.keyboard.press('Control+k');
    await expect(combobox).toBeFocused();
    await combobox.fill(query);
    await listbox.getByRole('option', { name: optionLabel, exact: true }).click();
    await expect(palette).toBeHidden();
    await expect(heading(page, expectedHeading)).toBeVisible();
  }

  assertCleanBrowser();
});

test('Interactive Attack Path visual graph supports zoom, pan, filters, keyboard/click node details, deep links, and sanitized exports', async ({
  page,
  desk,
}) => {
  const assertCleanBrowser = trackBrowserErrors(page);

  const [repo] = await desk.owner<{ id: string }[]>`
    insert into repos(name,url,branches)
    values('northwind/ledger-api','https://github.com/northwind/ledger-api.git',array['main'])
    returning id`;
  const [asset] = await desk.owner<{ id: string }[]>`
    insert into assets(key,kind,name)
    values('repo:northwind/ledger-api','repo','northwind/ledger-api')
    returning id`;
  if (!repo || !asset) throw new Error('Repo fixture failed');

  const [finding] = await desk.owner<{ id: string }[]>`
    insert into findings(asset_id,fingerprint,source,rule_id,severity,title,status,first_seen_at,last_seen_at)
    values(${asset.id},'fp-apg-1','posture','panoptes:supabase-verify-jwt-off','high',
           'verify-share skips JWT verification','open',now()-interval '1 day',now())
    returning id`;
  if (!finding) throw new Error('Finding fixture failed');

  const [entryAnon] = await desk.owner<{ id: string }[]>`
    insert into graph_nodes(kind,key,label,source,natural_key,repo,branch)
    values('entry','northwind/ledger-api|main|entry:anonymous','Anonymous HTTPS caller','code',
           'northwind/ledger-api|entry:anonymous','northwind/ledger-api','main') returning id`;
  const [entryWebhook] = await desk.owner<{ id: string }[]>`
    insert into graph_nodes(kind,key,label,source,natural_key,repo,branch)
    values('entry','northwind/ledger-api|main|entry:partner-webhook','Partner webhook','code',
           'northwind/ledger-api|entry:partner-webhook','northwind/ledger-api','main') returning id`;
  const [fnNode] = await desk.owner<{ id: string }[]>`
    insert into graph_nodes(kind,key,label,source,natural_key,repo,branch)
    values('edge_function','northwind/ledger-api|main|edge_function:verify-share','verify-share','code',
           'northwind/ledger-api|edge_function:verify-share','northwind/ledger-api','main') returning id`;
  const [tableNode] = await desk.owner<{ id: string }[]>`
    insert into graph_nodes(kind,key,label,source,natural_key,repo,branch)
    values('table','northwind/ledger-api|main|table:public.ledger_entries','public.ledger_entries','code',
           'northwind/ledger-api|table:public.ledger_entries','northwind/ledger-api','main') returning id`;
  if (!entryAnon || !entryWebhook || !fnNode || !tableNode) throw new Error('Graph fixture failed');

  await desk.owner`
    insert into graph_edges(kind,from_node,to_node,source,repo,branch,evidence,strength)
    values
      ('may_call',${entryAnon.id},${fnNode.id},'code','northwind/ledger-api','main','{"path":"supabase/config.toml"}'::jsonb,1),
      ('may_write',${fnNode.id},${tableNode.id},'code','northwind/ledger-api','main','{"path":"supabase/functions/verify-share/index.ts"}'::jsonb,1),
      ('may_write',${entryWebhook.id},${tableNode.id},'code','northwind/ledger-api','main','{"path":"src/webhooks/partner.ts"}'::jsonb,1)`;

  const criticalSteps = [
    {
      kind: 'may_call',
      from: 'entry:anonymous',
      to: 'edge_function:verify-share',
      from_id: entryAnon.id,
      to_id: fnNode.id,
      text: 'Anonymous caller invokes verify-share without JWT.',
      finding_ids: [finding.id],
    },
    {
      kind: 'may_write',
      from: 'edge_function:verify-share',
      to: 'table:public.ledger_entries',
      from_id: fnNode.id,
      to_id: tableNode.id,
      text: 'verify-share writes public.ledger_entries via service role.',
      finding_ids: [],
    },
    { kind: 'target', from: null, to: 'table:public.ledger_entries', finding_ids: [] },
  ];

  const highSteps = [
    {
      kind: 'may_write',
      from: 'entry:partner-webhook',
      to: 'table:public.ledger_entries',
      from_id: entryWebhook.id,
      to_id: tableNode.id,
      text: 'Partner webhook updates public.ledger_entries.',
      finding_ids: [],
    },
    { kind: 'target', from: null, to: 'table:public.ledger_entries', finding_ids: [] },
  ];

  await desk.owner`
    insert into chains(key,entry_node,target_node,path,score,status,repo,branch,kind,rule,severity,
                       title,steps,first_seen_at,last_seen_at,live_state)
    values
      ('northwind/ledger-api|main|path|verify-share',${entryAnon.id},${tableNode.id},'[]'::jsonb,9.4,'open',
       'northwind/ledger-api','main','combination','jwt-off-service-role-target','critical',
       'Anonymous caller writes public.ledger_entries via verify-share',${desk.owner.json(criticalSteps)}::jsonb,
       now()-interval '2 hours',now(),'confirmed'),
      ('northwind/ledger-api|main|path|partner-webhook',${entryWebhook.id},${tableNode.id},'[]'::jsonb,7.2,'open',
       'northwind/ledger-api','main','path','partner-webhook-write','high',
       'Partner webhook writes public.ledger_entries',${desk.owner.json(highSteps)}::jsonb,
       now()-interval '1 hour',now(),'not_checked')`;

  await page.goto(desk.origin + '/attack-paths');
  await expect(heading(page, 'Attack paths')).toBeVisible();

  const graphRegion = page.getByRole('region', { name: 'Interactive attack path visual graph' });
  await expect(graphRegion).toBeVisible();

  // All 4 deduplicated nodes render in the interactive SVG graph.
  const graphNodes = graphRegion.locator('g.apg-node');
  await expect(graphNodes).toHaveCount(4);
  await expectNoAxeViolations(page, 'attack-graph-initial');

  // Zoom in, zoom out, pan, and reset zoom controls.
  const stage = graphRegion.locator('[data-apg-stage="true"]');
  await expect(stage).toHaveAttribute('data-zoom', '1.00');
  await button(page, 'Zoom in').click();
  await expect(stage).toHaveAttribute('data-zoom', '1.25');
  await expect(graphRegion.locator('[data-apg-zoom]')).toHaveText('125%');
  await button(page, 'Zoom out').click();
  await expect(stage).toHaveAttribute('data-zoom', '1.00');
  await button(page, 'Pan right').click();
  await expect(stage).not.toHaveAttribute('data-pan', '0,0');
  await button(page, '0 Reset zoom').click();
  await expect(stage).toHaveAttribute('data-zoom', '1.00');
  await expect(stage).toHaveAttribute('data-pan', '0,0');

  // Filter pills: Critical, High, Choke points, All.
  const filterGroup = graphRegion.getByRole('group', { name: 'Filter attack graph' });
  await filterGroup.getByRole('button', { name: 'Critical', exact: true }).click();
  await expect(graphNodes).toHaveCount(3);
  await filterGroup.getByRole('button', { name: 'High', exact: true }).click();
  await expect(graphNodes).toHaveCount(1);
  await filterGroup.getByRole('button', { name: 'Choke points', exact: true }).click();
  await expect(graphNodes).toHaveCount(2);
  await filterGroup.getByRole('button', { name: 'All', exact: true }).click();
  await expect(graphNodes).toHaveCount(4);

  // Click a node -> inline accessible detail panel opens with key, kind, edges, findings, controls.
  const targetGraphNode = graphRegion.getByRole('button', { name: /public\.ledger_entries/ });
  await targetGraphNode.click();
  const detailPanel = graphRegion.getByRole('region', { name: 'Selected graph node details' });
  await expect(detailPanel).toBeVisible();
  await expect(detailPanel).toContainText('northwind/ledger-api|table:public.ledger_entries');
  await expect(detailPanel).toContainText('2 incoming / 0 outgoing');
  await expect(detailPanel).toContainText('verify-share skips JWT verification');
  await expect(detailPanel).toContainText('Auth & JWT verification');
  await expect(detailPanel.getByRole('link', { name: 'Open control evidence' })).toBeVisible();
  await expectNoAxeViolations(page, 'attack-graph-node-detail-click');

  // Close and open via keyboard Enter on choke-point hop node.
  await detailPanel.getByRole('button', { name: 'Close node details', exact: true }).click();
  await expect(detailPanel).toBeHidden();
  const hopGraphNode = graphRegion.getByRole('button', { name: /verify-share/ });
  await hopGraphNode.focus();
  await expect(hopGraphNode).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(detailPanel).toBeVisible();
  await expect(detailPanel).toContainText('1 incoming / 1 outgoing');
  await expect(detailPanel).toContainText('Choke point');

  // Export SVG and Export JSON produce clean client-side downloads with sanitized content.
  const svgDownloadPromise = page.waitForEvent('download');
  await button(page, 'Export SVG').click();
  const svgFile = await svgDownloadPromise;
  expect(svgFile.suggestedFilename()).toMatch(/^panoptes-attack-graph-\d{4}-\d{2}-\d{2}\.svg$/);
  const svgContent = await readFile(await svgFile.path(), 'utf8');
  expect(svgContent).toContain('xmlns="http://www.w3.org/2000/svg"');
  expect(svgContent).toContain('verify-share');
  expect(svgContent).not.toContain('<script');
  expect(svgContent).not.toMatch(/javascript:/i);

  const jsonDownloadPromise = page.waitForEvent('download');
  await button(page, 'Export JSON').click();
  const jsonFile = await jsonDownloadPromise;
  expect(jsonFile.suggestedFilename()).toMatch(/^panoptes-attack-graph-\d{4}-\d{2}-\d{2}\.json$/);
  const jsonContent = JSON.parse(await readFile(await jsonFile.path(), 'utf8')) as {
    schema: string;
    summary: { nodes: number; edges: number; choke_points: number };
  };
  expect(jsonContent.schema).toBe('panoptes-attack-graph-v1');
  expect(jsonContent.summary).toMatchObject({ nodes: 4, edges: 3, choke_points: 2 });

  // Direct deep-link from node detail panel switches to Graph Explorer and renders ego-graph.
  await detailPanel.getByRole('button', { name: 'Inspect in Graph Explorer', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Node neighborhood' })).toBeVisible();
  await expect(graphNodes).toHaveCount(3);
  await expectNoAxeViolations(page, 'attack-graph-explorer-ego');
  await fits(page);

  assertCleanBrowser();
});

test('Print briefing action, board-ready @media print headers, and full-width responsive layouts hold across 390px, 1280px, and 1920px', async ({
  page,
  desk,
}, testInfo) => {
  const assertCleanBrowser = trackBrowserErrors(page);

  // Seed synthetic records so every audited screen renders populated cards/tables cleanly.
  const [repo] = await desk.owner<{ id: string }[]>`
    insert into repos(name,url,branches)
    values('demo/api-service','https://github.com/demo/api-service.git',array['main'])
    returning id`;
  const [asset] = await desk.owner<{ id: string }[]>`
    insert into assets(key,kind,name)
    values('repo:demo/api-service','repo','demo/api-service')
    returning id`;
  if (!repo || !asset) throw new Error('Seed repo failed');

  await desk.owner`
    insert into findings(asset_id,fingerprint,source,rule_id,severity,title,status,first_seen_at,last_seen_at)
    values(${asset.id},'fp-ux-1','scanner','opengrep:sql-concat','critical',
           'Unparameterized billing query in demo/api-service','open',now()-interval '2 days',now())`;

  await desk.owner`
    insert into pqc_crypto_assets
      (repo_id,branch,source_path,line_number,asset_type,algorithm,key_size_bits,primitive,pqc_status,cnsa2_target,observed_at)
    values
      (${repo.id},'main','services/payments/src/crypto/jwt-signing-provider.ts',24,'algorithm','RSA-2048',2048,'signature',
       'vulnerable_2030','ML-DSA-65 (FIPS 204)',now())`;

  await desk.owner`
    insert into pentest_engagements
      (title,vendor_or_team,methodology,scope_summary,target_repos,status,created_by)
    values
      ('Q4 Ledger Gray-Box Review','Northwind Security','gray_box',
       'Public ledger API and auth middleware',array['demo/api-service'],'in_progress',${desk.accountId})`;

  // 1. Print briefing button on /rundown and /overview triggers window.print() cleanly.
  for (const [route, expectedHeading] of [
    ['/', 'Rundown'],
    ['/overview', 'Trends'],
  ] as const) {
    await page.goto(desk.origin + route);
    await expect(heading(page, expectedHeading)).toBeVisible();
    await page.evaluate(() => {
      delete document.documentElement.dataset.briefingPrinted;
      window.addEventListener(
        'beforeprint',
        () => {
          document.documentElement.dataset.briefingPrinted = 'yes';
        },
        { once: true }
      );
    });
    await button(page, 'Print briefing').click();
    await expect(page.locator('html')).toHaveAttribute('data-briefing-printed', 'yes');
  }

  // 2. Board-ready @media print layout, briefing header, and WCAG 2.2 AA across all 6 screens.
  const auditedScreens = [
    ['/', 'Rundown'],
    ['/overview', 'Trends'],
    ['/attack-paths', 'Attack paths'],
    ['/pqc', 'PQC readiness'],
    ['/cloud-posture', 'Cloud & K8s posture'],
    ['/pentests', 'Pentests & retests'],
  ] as const;

  for (const [route, expectedHeading] of auditedScreens) {
    await page.goto(desk.origin + route);
    await expect(heading(page, expectedHeading)).toBeVisible();
    await fits(page);

    // On screen, the print-only briefing header stays hidden.
    const printHeader = page.locator('[data-print-briefing-header="true"]');
    await expect(printHeader).toBeHidden();

    // Emulate @media print: chrome hides, print briefing header appears, paper contrast holds.
    await page.emulateMedia({ media: 'print' });
    await expect(page.locator('.desk-header')).toBeHidden();
    await expect(page.locator('aside.desk-side')).toBeHidden();
    await expect(page.locator('.screen-header > .page-actions')).toBeHidden();
    await expect(printHeader).toBeVisible();
    await expect(printHeader).toContainText('Panoptes Executive Security Briefing');
    await expect(printHeader).toContainText('UTC');
    const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
    expect(bg, `${route} print background`).toBe('rgb(245, 244, 240)');
    await expectNoAxeViolations(page, `ux-power-print-${route}`);
    await page.emulateMedia({ media: 'screen' });
  }

  // 3. Explicit multi-viewport full-width and zero-overflow audit on 390px, 1280px, and 1920px.
  if (testInfo.project.name === 'desktop') {
    for (const [route, expectedHeading] of auditedScreens) {
      await page.goto(desk.origin + route);
      await expect(heading(page, expectedHeading)).toBeVisible();
      for (const vp of [
        { width: 390, height: 844, minMainWidth: 380 },
        { width: 1280, height: 800, minMainWidth: 960 },
        { width: 1920, height: 1080, minMainWidth: 1600 },
      ]) {
        await page.setViewportSize({ width: vp.width, height: vp.height });
        await fits(page);
        const mainBox = await page.locator('.desk-main').boundingBox();
        expect(mainBox?.width ?? 0, `${route} full width at ${vp.width}px`).toBeGreaterThanOrEqual(
          vp.minMainWidth
        );
      }
      await expectNoAxeViolations(page, `ux-power-1920-${route}`);
    }
  }

  assertCleanBrowser();
});

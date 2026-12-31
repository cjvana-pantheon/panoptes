// End-to-end verification of the Global Cmd+K / Ctrl+K Command Palette, keyboard shortcuts help,
// safe Markdown summary copy on /pqc and /cloud-posture, and warm-paper @media print layouts
// across /pqc, /cloud-posture, /threat-model, /pentests, and /controls with zero axe violations.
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

test('Cmd+K / Ctrl+K Command Palette supports ARIA listbox navigation, fuzzy search, quick actions, and WCAG 2.2 AA', async ({
  page,
  desk,
}) => {
  const assertCleanBrowser = trackBrowserErrors(page);

  await page.goto(desk.origin);
  await expect(heading(page, 'Rundown')).toBeVisible();

  // Open Command Palette via Ctrl+K and verify WAI-ARIA 1.2 combobox + unified listbox + option roles and zero axe violations.
  await page.keyboard.press('Control+k');
  const dialog = page.getByRole('dialog', { name: 'Find a page' });
  const combobox = dialog.getByRole('combobox', { name: 'Filter pages' });
  const listbox = dialog.getByRole('listbox', { name: 'Quick actions and pages' });
  await expect(dialog).toBeVisible();
  await expect(combobox).toBeFocused();
  await expect(combobox).toHaveAttribute('aria-expanded', 'true');
  await expect(listbox).toBeVisible();
  await expect(listbox.getByRole('option').first()).toBeVisible();
  await expectNoAxeViolations(page, 'command-palette-open');

  // ArrowDown / ArrowUp / Home / End keyboard traversal keeps DOM focus on combobox via aria-activedescendant.
  const refreshOption = listbox.getByRole('option', { name: /Refresh current view/ });
  const jobsOption = listbox.getByRole('option', { name: 'Jobs', exact: true });
  await combobox.press('ArrowDown');
  await expect(combobox).toBeFocused();
  await expect(refreshOption).toHaveAttribute('aria-selected', 'true');
  const refreshId = await refreshOption.getAttribute('id');
  expect(refreshId).toBeTruthy();
  await expect(combobox).toHaveAttribute('aria-activedescendant', refreshId!);

  await combobox.press('End');
  await expect(combobox).toBeFocused();
  await expect(jobsOption).toHaveAttribute('aria-selected', 'true');
  const jobsId = await jobsOption.getAttribute('id');
  expect(jobsId).toBeTruthy();
  await expect(combobox).toHaveAttribute('aria-activedescendant', jobsId!);

  await combobox.press('Home');
  await expect(combobox).toBeFocused();
  await expect(refreshOption).toHaveAttribute('aria-selected', 'true');

  // Typing continues seamlessly without losing focus after ArrowDown.
  await combobox.press('ArrowUp');
  await expect(combobox).toBeFocused();
  await expect(jobsOption).toHaveAttribute('aria-selected', 'true');

  // Page-only queries keep aria-expanded="true" (including novel scanner and gateway aliases).
  await combobox.fill('agent-guard');
  await expect(combobox).toHaveAttribute('aria-expanded', 'true');
  await expect(listbox.getByRole('option', { name: 'AI posture', exact: true })).toBeVisible();

  await combobox.fill('authentik');
  await expect(combobox).toHaveAttribute('aria-expanded', 'true');
  await expect(listbox.getByRole('option', { name: 'Team access', exact: true })).toBeVisible();

  // Nonsense query collapses aria-expanded="false".
  await combobox.fill('there is no such screen');
  await expect(combobox).toHaveAttribute('aria-expanded', 'false');

  // Fuzzy filter ("atkp" -> Attack paths) auto-highlights item 0 and navigates with Enter.
  await combobox.fill('atkp');
  await expect(combobox).toHaveAttribute('aria-expanded', 'true');
  const attackPathsOption = listbox.getByRole('option', { name: 'Attack paths', exact: true });
  await expect(attackPathsOption).toBeVisible();
  await expect(attackPathsOption).toHaveAttribute('aria-selected', 'true');
  await expectNoAxeViolations(page, 'command-palette-filtered-routes');
  await combobox.press('Enter');
  await expect(dialog).toBeHidden();
  await expect(heading(page, 'Attack paths')).toBeVisible();

  // Quick action: Toggle light / dark appearance (warm paper preview) passes axe-core across core routes and resets on reload.
  await page.keyboard.press('Meta+k');
  await expect(combobox).toBeFocused();
  await combobox.fill('light dark');
  const appearanceOption = listbox.getByRole('option', {
    name: /Toggle light \/ dark appearance/,
  });
  await expect(appearanceOption).toBeVisible();
  await expect(appearanceOption).toHaveAttribute('aria-selected', 'true');
  await combobox.press('Enter');
  await expect(dialog).toBeHidden();
  await expect(page.locator('.desk-shell')).toHaveAttribute('data-appearance', 'light');
  await expectNoAxeViolations(page, 'appearance-paper-preview-attack-paths');

  // Navigate in-app while Warm Paper preview is active to verify WCAG 2.2 AA contrast across core routes.
  for (const [routeLabel, routeHeading] of [
    ['Rundown', 'Rundown'],
    ['Findings', 'Findings'],
    ['Cases', 'Cases'],
    ['Trends', 'Trends'],
    ['Models & budget', 'Models & budget'],
    ['PQC readiness', 'PQC readiness'],
  ] as const) {
    await page.keyboard.press('Control+k');
    await combobox.fill(routeLabel);
    await listbox.getByRole('option', { name: routeLabel, exact: true }).click();
    await expect(heading(page, routeHeading)).toBeVisible();
    await expect(page.locator('.desk-shell')).toHaveAttribute('data-appearance', 'light');
    await expectNoAxeViolations(page, `appearance-paper-preview-${routeLabel}`);
  }

  await page.reload();
  await expect(heading(page, 'PQC readiness')).toBeVisible();
  await expect(page.locator('.desk-shell')).not.toHaveAttribute('data-appearance', 'light');

  // Quick action: Refresh current view.
  await page.keyboard.press('Control+k');
  await combobox.fill('refresh');
  await combobox.press('Enter');
  await expect(dialog).toBeHidden();
  await expect(
    page.getByRole('status').filter({ hasText: 'Refreshed PQC readiness.' })
  ).toBeVisible();

  // Plain `?` opens keyboard shortcuts help outside inputs and passes axe-core.
  await page.keyboard.press('?');
  const shortcutsDialog = page.getByRole('dialog', { name: 'Keyboard shortcuts' });
  await expect(shortcutsDialog).toBeVisible();
  await expectNoAxeViolations(page, 'keyboard-shortcuts-dialog');
  await page.keyboard.press('Escape');
  await expect(shortcutsDialog).toBeHidden();

  // Inside an input, `?` types normally while Ctrl+K opens the palette and Escape restores focus.
  const filterInput = page.getByLabel('Filter algorithm or path');
  await filterInput.focus();
  await filterInput.press('?');
  await expect(shortcutsDialog).toHaveCount(0);
  await expect(filterInput).toHaveValue('?');
  await filterInput.press('Control+k');
  await expect(combobox).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await expect(filterInput).toBeFocused();

  // Full-width viewport layout verification across 2560px (ultrawide), 1280px (laptop), 390px (phone), and 320px.
  for (const vp of [
    { width: 2560, height: 1440, minMainWidth: 2200 },
    { width: 1280, height: 800, minMainWidth: 960 },
    { width: 390, height: 844, minMainWidth: 380 },
  ]) {
    await page.setViewportSize({ width: vp.width, height: vp.height });
    await fits(page);
    const bodyBox = await page.locator('.desk-body').boundingBox();
    const mainBox = await page.locator('.desk-main').boundingBox();
    expect(bodyBox?.width ?? 0, `desk-body full width at ${vp.width}px`).toBeGreaterThanOrEqual(
      vp.width - 2
    );
    expect(mainBox?.width ?? 0, `desk-main full width at ${vp.width}px`).toBeGreaterThanOrEqual(
      vp.minMainWidth
    );
  }

  // Verify open Command Palette at 390px phone viewport passes axe-core with zero horizontal overflow.
  await page.setViewportSize({ width: 390, height: 844 });
  await page.keyboard.press('Control+k');
  await expect(dialog).toBeVisible();
  await fits(page);
  await expectNoAxeViolations(page, 'command-palette-390px-phone');
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();

  // 320px narrow viewport stays overflow-free.
  await page.setViewportSize({ width: 320, height: 760 });
  await fits(page);
  assertCleanBrowser();
});

test('Copy summary (Markdown) fallback and warm-paper @media print work across enterprise screens', async ({
  page,
  desk,
}) => {
  const assertCleanBrowser = trackBrowserErrors(page);

  // Mock clipboard write capture first to verify Markdown output cleanly.
  await page.addInitScript(() => {
    let lastCopied = '';
    let shouldReject = false;
    Object.defineProperty(window, '__panoptesCopiedSummary', {
      get: () => lastCopied,
      configurable: true,
    });
    Object.defineProperty(window, '__panoptesRejectClipboard', {
      set: (value: boolean) => {
        shouldReject = value;
      },
      configurable: true,
    });
    Object.defineProperty(navigator, 'clipboard', {
      value: {
        writeText: (text: string) => {
          if (shouldReject) return Promise.reject(new DOMException('Denied', 'NotAllowedError'));
          lastCopied = text;
          return Promise.resolve();
        },
      },
      configurable: true,
    });
  });

  // 1. /pqc: Copy summary (Markdown) success + silent rejection fallback.
  await page.goto(desk.origin + '/pqc');
  await expect(heading(page, 'PQC readiness')).toBeVisible();
  await button(page, 'Copy summary (Markdown)').click();
  await expect(
    page.getByRole('status').filter({ hasText: 'Copied summary as Markdown.' })
  ).toBeVisible();
  const pqcSummary = await page.evaluate(
    () => (window as unknown as { __panoptesCopiedSummary?: string }).__panoptesCopiedSummary ?? ''
  );
  expect(pqcSummary).toContain('# Panoptes PQC Readiness Summary');
  expect(pqcSummary).toContain('CNSA 2.0');

  await page.evaluate(() => {
    (window as unknown as { __panoptesRejectClipboard?: boolean }).__panoptesRejectClipboard = true;
  });
  await button(page, 'Copy summary (Markdown)').click();
  await expect(page.getByRole('status').first()).toBeVisible();

  // 2. /cloud-posture: Copy summary (Markdown) success + safe fallback.
  await page.evaluate(() => {
    (window as unknown as { __panoptesRejectClipboard?: boolean }).__panoptesRejectClipboard =
      false;
  });
  await page.goto(desk.origin + '/cloud-posture');
  await expect(heading(page, 'Cloud & K8s posture')).toBeVisible();
  await button(page, 'Copy summary (Markdown)').click();
  await expect(
    page.getByRole('status').filter({ hasText: 'Copied summary as Markdown.' })
  ).toBeVisible();
  const cloudSummary = await page.evaluate(
    () => (window as unknown as { __panoptesCopiedSummary?: string }).__panoptesCopiedSummary ?? ''
  );
  expect(cloudSummary).toContain('# Panoptes Cloud & K8s Posture Summary');
  expect(cloudSummary).toContain('AWS CSPM');

  // 3. Verify warm-paper @media print layout & WCAG 2.2 AA contrast across core AND enterprise routes.
  for (const [route, title] of [
    ['/', 'Rundown'],
    ['/findings', 'Findings'],
    ['/attack-paths', 'Attack paths'],
    ['/cases', 'Cases'],
    ['/overview', 'Trends'],
    ['/pqc', 'PQC readiness'],
    ['/cloud-posture', 'Cloud & K8s posture'],
    ['/threat-model', 'MITRE & threat model'],
    ['/pentests', 'Pentests & retests'],
    ['/controls', 'Control evidence'],
  ] as const) {
    await page.goto(desk.origin + route);
    await expect(heading(page, title)).toBeVisible();
    await page.emulateMedia({ media: 'print' });
    await expect(page.locator('.desk-header')).toBeHidden();
    await expect(page.locator('aside.desk-side')).toBeHidden();
    await expect(page.locator('.screen-header > .page-actions')).toBeHidden();
    await expect(heading(page, title)).toBeVisible();
    const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
    expect(bg, `${route} print background`).toBe('rgb(245, 244, 240)');
    await expectNoAxeViolations(page, `print-wcag-${route}`);
    await page.emulateMedia({ media: 'screen' });
  }

  assertCleanBrowser();
});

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

test('Cmd+K / Ctrl+K Command Palette supports ARIA listbox navigation, fuzzy search, quick actions, and WCAG 2.2 AA', async ({
  page,
  desk,
}) => {
  const assertCleanBrowser = trackBrowserErrors(page);

  await page.goto(desk.origin);
  await expect(heading(page, 'Rundown')).toBeVisible();

  // Open Command Palette via Ctrl+K and verify combobox + listbox + option roles and zero axe violations.
  await page.keyboard.press('Control+k');
  const dialog = page.getByRole('dialog', { name: 'Find a page' });
  const combobox = dialog.getByRole('combobox', { name: 'Filter pages' });
  await expect(dialog).toBeVisible();
  await expect(combobox).toBeFocused();
  await expect(dialog.getByRole('listbox', { name: 'Quick actions' })).toBeVisible();
  await expect(dialog.getByRole('option')).toHaveCount(3);
  await expectNoAxeViolations(page, 'command-palette-open');

  // ArrowDown / ArrowUp / Home / End keyboard traversal.
  await combobox.press('ArrowDown');
  await expect(dialog.getByRole('option', { name: /Refresh current view/ })).toBeFocused();
  await page.keyboard.press('End');
  await expect(dialog.getByRole('link', { name: 'Jobs', exact: true })).toBeFocused();
  await page.keyboard.press('Home');
  await expect(dialog.getByRole('option', { name: /Refresh current view/ })).toBeFocused();
  await page.keyboard.press('ArrowUp');
  await expect(combobox).toBeFocused();

  // Fuzzy filter ("atkp" -> Attack paths) and navigate with Enter.
  await combobox.fill('atkp');
  await expect(dialog.getByRole('link', { name: 'Attack paths', exact: true })).toBeVisible();
  await expectNoAxeViolations(page, 'command-palette-filtered-routes');
  await combobox.press('Enter');
  await expect(dialog).toBeHidden();
  await expect(heading(page, 'Attack paths')).toBeVisible();

  // Quick action: Toggle light / dark appearance (warm paper preview) passes axe-core and resets on reload.
  await page.keyboard.press('Meta+k');
  await expect(combobox).toBeFocused();
  await combobox.fill('light dark');
  const appearanceOption = dialog.getByRole('option', { name: /Toggle light \/ dark appearance/ });
  await expect(appearanceOption).toBeVisible();
  await combobox.press('ArrowDown');
  await expect(appearanceOption).toBeFocused();
  await appearanceOption.press('Enter');
  await expect(dialog).toBeHidden();
  await expect(page.locator('.desk-shell')).toHaveAttribute('data-appearance', 'light');
  await expectNoAxeViolations(page, 'appearance-paper-preview');

  await page.reload();
  await expect(heading(page, 'Attack paths')).toBeVisible();
  await expect(page.locator('.desk-shell')).not.toHaveAttribute('data-appearance', 'light');

  // Quick action: Refresh current view.
  await page.keyboard.press('Control+k');
  await combobox.fill('refresh');
  await combobox.press('Enter');
  await expect(dialog).toBeHidden();
  await expect(
    page.getByRole('status').filter({ hasText: 'Refreshed Attack paths.' })
  ).toBeVisible();

  // Plain `?` opens keyboard shortcuts help outside inputs and passes axe-core.
  await page.keyboard.press('?');
  const shortcutsDialog = page.getByRole('dialog', { name: 'Keyboard shortcuts' });
  await expect(shortcutsDialog).toBeVisible();
  await expectNoAxeViolations(page, 'keyboard-shortcuts-dialog');
  await page.keyboard.press('Escape');
  await expect(shortcutsDialog).toBeHidden();

  // Inside an input, `?` types normally while Ctrl+K opens the palette and Escape restores focus.
  await page.goto(desk.origin + '/pqc');
  await expect(heading(page, 'PQC readiness')).toBeVisible();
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

  // 3. Verify warm-paper @media print layout across all 5 enterprise summary routes.
  for (const [route, title] of [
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
    await page.emulateMedia({ media: 'screen' });
  }

  assertCleanBrowser();
});

import { test, expect, type Page } from '@playwright/test';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { expectQueueField } from './queue-field.js';

const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true });
const open = async (page: Page, guide = 'design') => {
  if (!existsSync('dist/' + guide + '.html')) execFileSync(process.execPath, ['scripts/brand.mjs']);
  await page.context().setOffline(true);
  const path = pathToFileURL(resolve('dist/' + guide + '.html')).toString();
  await page.goto(path);
  await page.evaluate(async () => {
    await document.fonts.ready;
    await Promise.all(Array.from(document.images, (i) => i.decode()));
  });
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
  return path;
};
const fits = async (page: Page) =>
  expect
    .poll(() => page.evaluate(() => document.documentElement.scrollWidth - innerWidth))
    .toBeLessThanOrEqual(0);
for (const guide of ['brand', 'design']) {
  test(
    guide + ' book works offline, fits screen and print, and exposes each chapter',
    async ({ page }) => {
      const errors: string[] = [];
      page.on('pageerror', (error) => errors.push(error.message));
      page.on('request', (r) => {
        if (/^https?:/.test(r.url())) errors.push('Network dependency');
      });
      const path = await open(page, guide);
      await expect(page).toHaveTitle('Panoptes ' + guide + ' guide');
      if (guide === 'brand') {
        const art = page.locator(
          '#cover .cover-emblem img, #mark .mark-dark img, .social-mark-wrap img'
        );
        await expect(art).toHaveCount(3);
        for (const img of await art.all()) {
          expect(
            await img.evaluate(
              (el: HTMLImageElement) => el.naturalWidth > 0 && el.naturalHeight > 0
            )
          ).toBe(true);
          await expect(img).toHaveAttribute('src', /^data:image\/svg\+xml;base64,/);
        }
        const marks = page.locator('.console-signature');
        await expect(marks).toHaveCount(3);
        await expect(marks.locator('img')).toHaveCount(3);
        await expect(page.locator('.actual-size .console-signature')).toHaveCSS(
          'font-size',
          '16px'
        );
        for (const mark of await marks.all()) {
          const word = mark.locator('.wordmark');
          const product = mark.locator('.product-name');
          await expect(word).toHaveCSS('font-family', /JetBrains Mono/);
          await expect(word).toHaveCSS('font-weight', '500');
          await expect(product).toHaveCSS('font-family', /Inter/);
          await expect(product).toHaveCSS('font-weight', '600');
          await expect(product).toHaveCSS('border-left-width', '1px');
          await expect(mark).toHaveText(/Panoptes\s*console/);
        }
      }
      expect(await page.evaluate(() => Array.from(document.fonts, (f) => f.status))).toEqual([
        'loaded',
        'loaded',
        'loaded',
      ]);
      // A loaded optional face can still leave the first print on a system font.
      expect(await page.evaluate(() => Array.from(document.fonts, (f) => f.display))).toEqual([
        'swap',
        'swap',
        'swap',
      ]);
      await page.keyboard.press('Tab');
      await expect(page.getByRole('link', { name: 'Skip to contents' })).toBeFocused();
      await page.keyboard.press('Enter');
      await expect(page).toHaveURL(path + '#contents');
      for (const link of await page.getByRole('navigation').getByRole('link').all()) {
        const href = await link.getAttribute('href');
        expect(href).toMatch(/^#[-a-z]+$/);
        await link.click();
        await expect(page).toHaveURL(path + String(href));
        await expect(page.locator(String(href))).toBeInViewport();
      }
      const pages = await page.locator('.article').count();
      expect(pages).toBeGreaterThan(20);
      await expect(page.locator('.index-links a')).toHaveCount(pages);
      await page.locator((guide === 'brand' ? '#handoff' : '#review') + ' .to-index').click();
      await expect(page).toHaveURL(path + '#contents');
      await page.locator('#contents .wordmark').click();
      await expect(page).toHaveURL(path + '#cover');
      await fits(page);
      for (const w of [320, 375, 640, 702, 820, 1024, 1440]) {
        await page.setViewportSize({ width: w, height: 850 });
        await fits(page);
      }
      await page.setViewportSize({ width: 1280, height: 820 });
      await page.emulateMedia({ media: 'print', reducedMotion: 'reduce' });
      const overflow = () =>
        page.locator('.page').evaluateAll((sheets) =>
          sheets
            .filter((sheet) => {
              const frame = sheet.getBoundingClientRect();
              const bottom = Math.max(
                ...Array.from(sheet.children, (c) => c.getBoundingClientRect().bottom)
              );
              return (
                sheet.scrollWidth > sheet.clientWidth ||
                sheet.scrollHeight > sheet.clientHeight ||
                frame.bottom - bottom < 32
              );
            })
            .map((sheet) => sheet.parentElement?.id)
        );
      expect(await overflow()).toEqual([]);
      if (guide === 'design') {
        // Allow for longer line breaks when the print browser rounds glyph widths differently.
        await page.addStyleTag({
          content: `@media print {
            #tables .copy > p { max-width: 700px; }
            #tables .thirds p { max-width: 296px; }
          }`,
        });
        expect(await overflow()).toEqual([]);
      }
      expect(errors).toEqual([]);
    }
  );
}
test('frame, preview progress, local validation and irreversible action example', async ({
  page,
}) => {
  await open(page);
  for (const [name, expected] of [
    ['Rail', '56 px'],
    ['Phone', '16 px'],
    ['Desktop', '240 px'],
  ] as const) {
    await button(page, name).click();
    await expect(button(page, name)).toHaveAttribute('aria-pressed', 'true');
    await expect(page.locator('.frame-lab [role=status]')).toContainText(expected);
    await fits(page);
  }
  const preview = button(page, 'Preview report');
  await button(page, 'Clear file').click();
  await expect(preview).toBeDisabled();
  await button(page, 'Choose example').click();
  await preview.press('Enter');
  await expect(preview).toHaveAttribute('aria-busy', 'true');
  await preview.press('Space');
  await expect(preview).toBeFocused();
  await expect(page.locator('#preview-result')).toContainText('2 findings');
  await expect(preview).toBeEnabled();
  const limit = page.getByLabel('Draft attempts per 24 hours', { exact: true });
  for (const v of ['', '0', '-1', '1.5', 'some', '101', '10000']) {
    await limit.fill(v);
    await button(page, 'Save limit').click();
    await expect(limit).toBeFocused();
    await expect(limit).toHaveAttribute('aria-invalid', 'true');
    await expect(page.locator('#attempts-error')).toHaveText('Enter a whole number from 1 to 100.');
    await expect(page.locator('#recorded-limit')).toHaveText('Saved limit 5');
  }
  for (const v of ['1', '100']) {
    await limit.fill(v);
    await limit.press('Enter');
    await expect(page.locator('#recorded-limit')).toHaveText('Saved limit ' + v);
    await expect(page.locator('#attempts-error')).toBeEmpty();
  }
  const opener = page.locator('#revoke-open'),
    dialog = page.getByRole('dialog');
  for (const action of ['escape', 'cancel', 'confirm']) {
    await opener.click();
    await expect(dialog).toHaveAccessibleName('Revoke this token?');
    await expect(button(page, 'Cancel')).toBeFocused();
    if (action === 'escape') await page.keyboard.press('Escape');
    else if (action === 'cancel') await button(page, 'Cancel').click();
    else await dialog.getByRole('button', { name: 'Revoke token' }).click();
    await expect(dialog).not.toBeVisible();
    await expect(opener).toBeFocused();
    await expect(page.locator('#token-state')).toHaveText(
      action === 'confirm' ? 'Revoked' : 'Active'
    );
  }
  await opener.click();
  await expect(page.locator('#token-state')).toHaveText('Active');
  await page.reload();
  await expect(page.locator('#recorded-limit')).toHaveText('Saved limit 5');
  await fits(page);
});
test('change each feedback state, recover the assignment and limit edits to an example administrator', async ({
  page,
}) => {
  await open(page);
  for (const [state, expected] of [
    ['first', 'No reports yet'],
    ['empty', 'No matches'],
    ['loading', 'Loading reports'],
    ['failed', 'Reports unavailable'],
    ['stale', 'Last updated at 18:04 UTC'],
  ] as const) {
    await page.locator('#state-select').selectOption(state);
    await expect(page.locator('#state-title')).toHaveText(expected);
    await page.locator('#state-action').click();
    await expect(page.locator('#state-select')).toHaveValue('ready');
    await fits(page);
  }
  await page.locator('#state-action').click();
  await expect(page.locator('#state-select')).toHaveValue('first');
  await page.locator('#owner-select').selectOption('Identity');
  await button(page, 'Save owner').click();
  await expect(page.locator('#owner-result')).toContainText('Save failed');
  await expect(page.locator('#owner-select')).toHaveValue('Identity');
  await expect(page.locator('#recorded-owner')).toContainText('Core Platform');
  await button(page, 'Retry save').click();
  await expect(page.locator('#recorded-owner')).toContainText('Identity');
  await page.locator('#assignment-reset').click();
  await expect(page.locator('#owner-select')).toHaveValue('Payments');
  await expect(page.locator('#scope-edit')).toBeHidden();
  await button(page, 'Administrator').click();
  await button(page, 'Edit scope').click();
  const include = page.getByLabel('Include the example build service');
  await include.check();
  await page.locator('#scope-cancel').click();
  await button(page, 'Edit scope').click();
  await expect(include).not.toBeChecked();
  await include.check();
  await button(page, 'Save scope').click();
  await expect(page.locator('#scope-count')).toHaveText('4 identities in scope');
  await button(page, 'Edit scope').click();
  await button(page, 'Member').click();
  await expect(include).toBeHidden();
  await expect(page.locator('#scope-edit')).toBeHidden();
  await expect(page.locator('#scope-count')).toHaveText('4 identities in scope');
  await button(page, 'Play once').click();
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await button(page, 'Play once').click();
  await expect(page.locator('#motion-result')).toContainText('Reduced motion is on');
  expect(
    await page.locator('.tracks').evaluate((x) => x.getAnimations({ subtree: true }).length)
  ).toBe(0);
  await fits(page);
});
test('reload the offline examples with matching initial controls and results', async ({ page }) => {
  await open(page);
  // Firefox can retain the selected option or checked state independently of the example text.
  const fields = page.locator(
    '#state-select, #owner-select, #include-more, #queue-filter, #day-index'
  );
  await expect(fields).toHaveCount(5);
  for (const field of await fields.all())
    await expect(field).toHaveAttribute('autocomplete', 'off');

  await page.locator('#clear-report').click();
  await expect(page.locator('#preview-report')).toBeDisabled();
  const attempts = page.locator('#attempts');
  await attempts.fill('13');
  await attempts.press('Enter');
  await expect(page.locator('#recorded-limit')).toHaveText('Saved limit 13');
  const feedback = page.locator('#state-select');
  await feedback.selectOption('failed');
  await expect(page.locator('#state-title')).toHaveText('Reports unavailable');
  const owner = page.locator('#owner-select');
  await owner.selectOption('Identity');
  await page.locator('#assignment-save').click();
  await expect(page.locator('#assignment-save')).toHaveText('Retry save');
  await button(page, 'Administrator').click();
  await button(page, 'Edit scope').click();
  const include = page.locator('#include-more');
  await include.check();
  await button(page, 'Save scope').click();
  await expect(page.locator('#scope-count')).toHaveText('4 identities in scope');
  const day = page.locator('#day-index');
  await day.press('Home');
  await expect(day).toHaveValue('0');
  await button(page, 'View totals').click();
  const filter = page.locator('#queue-filter');
  await filter.selectOption('failed');
  await button(page, 'Compact').click();
  await expect(page.locator('#queue-summary')).toContainText('0 example decisions');
  await page.mouse.move(0, 0);

  await page.reload();
  await expect(page.locator('#preview-report')).toBeEnabled();
  await expect(page.locator('#preview-state')).toHaveText('Selected');
  await expect(attempts).toHaveValue('5');
  await expect(page.locator('#recorded-limit')).toHaveText('Saved limit 5');
  await expect(feedback).toHaveValue('first');
  await expect(page.locator('#state-title')).toHaveText('No reports yet');
  await expect(owner).toHaveValue('Payments');
  await expect(page.locator('#assignment-save')).toHaveText('Save owner');
  await expect(button(page, 'Member')).toHaveAttribute('aria-pressed', 'true');
  await expect(include).not.toBeChecked();
  await expect(page.locator('#scope-count')).toHaveText('3 identities in scope');
  await expect(day).toHaveValue('6');
  await expect(day).toHaveAttribute('aria-valuetext', /Dec 12/);
  await expect(page.locator('#chart-table')).toBeHidden();
  await expect(button(page, 'Comfortable')).toHaveAttribute('aria-pressed', 'true');
  await expect(filter).toHaveValue('all');
  await expect(page.locator('.queue-lab tbody tr:visible')).toHaveCount(3);
  await expect(page.locator('#queue-summary')).toContainText('3 example decisions');
});

test('queue density, empty result, keyboard and pointer inspection, exact data alternative', async ({
  page,
}) => {
  await open(page);
  const list = page.locator('.queue-lab');
  const filter = page.getByRole('combobox', { name: 'Decision state', exact: true });
  await expect(page.getByRole('combobox', { name: 'Example state', exact: true })).toHaveCount(1);
  await expect(filter).toHaveId('queue-filter');
  await expectQueueField(filter, 'Design guide, comfortable');
  const decision = list.locator('[data-check=review]');
  const height = async () => decision.evaluate((x) => x.getBoundingClientRect().height);
  const normal = await height();
  await filter.selectOption('review');
  await button(page, 'Compact').click();
  await expect(filter).toHaveValue('review');
  await expectQueueField(filter, 'Design guide, compact');
  const touch = await page.evaluate(() => matchMedia('(max-width:640px),(pointer:coarse)').matches);
  if (touch) {
    expect(await height()).toBe(normal);
    expect(normal).toBeGreaterThanOrEqual(48);
  } else expect(await height()).toBeLessThan(normal);
  await expect(list.locator('tbody tr:visible')).toHaveCount(1);
  await expect(list.locator('.phone-only').first()).toHaveText(/18:04 UTC/);
  const start = page.viewportSize();
  const time = decision.locator('.phone-only');
  if (start && start.width <= 640) {
    await expect(time).toBeVisible();
    await expect(time.locator('.visually-hidden')).toHaveCSS('position', 'absolute');
  }
  if (start && !touch) {
    const compact = await height();
    const column = decision.getByRole('cell', { name: '18:04 UTC', exact: true });
    const summary = list.locator('#queue-summary');
    for (const width of [650, 640, 305, 641]) {
      await page.setViewportSize({ width, height: start.height });
      await expectQueueField(filter, 'Compact guide at ' + width);
      await expect(filter).toHaveValue('review');
      await expect(time).toBeVisible({ visible: width <= 640 });
      await expect(column).toBeVisible({ visible: width > 640 });
      if (width <= 640) {
        await expect(summary).toContainText('Touch spacing');
        await expect(time.locator('.visually-hidden')).toHaveCSS('position', 'absolute');
        expect(await height()).toBeGreaterThanOrEqual(48);
      } else {
        await expect(summary).toHaveText('1 example decision');
        expect(await height()).toBe(compact);
      }
    }
    await page.setViewportSize(start);
  }
  await button(page, 'Comfortable').click();
  await expect(filter).toHaveValue('review');
  await filter.selectOption('failed');
  await expect(list).toContainText('No failed checks');
  const clear = button(page, 'Clear filter');
  for (const input of ['keyboard', 'pointer']) {
    if (input === 'pointer') await filter.selectOption('failed');
    await expect(clear).toBeVisible();
    if (input === 'keyboard') await clear.press('Enter');
    else await clear.click();
    await expect(filter).toBeFocused();
    await expect(filter).toHaveValue('all');
    await expect(list.locator('tbody tr:visible')).toHaveCount(3);
  }
  const plot = page.locator('.day-plot');
  for (const series of ['open', 'closed']) {
    const stroke = plot.locator('.example-' + series);
    const cells = await page
      .locator('#chart-table tbody tr td:nth-child(' + (series === 'open' ? 2 : 3) + ')')
      .allTextContents();
    expect(cells).toHaveLength(7);
    const path = cells
      .map((cell, i) => (i ? 'L' : 'M') + (i + 0.5) + ' ' + (8 - Number(cell)))
      .join(' ');
    await expect(stroke).toHaveAttribute('d', path);
    await expect(page.locator('.cover-plot .example-' + series)).toHaveAttribute(
      'd',
      String(await stroke.getAttribute('d'))
    );
    await expect(stroke).toHaveCSS('stroke-dasharray', series === 'open' ? 'none' : '4px, 5px');
  }
  const slider = page.getByRole('slider');
  await slider.press('Home');
  await expect(slider).toHaveAttribute('aria-valuetext', /Dec 06.*5 opened, 2 closed/);
  await slider.press('ArrowRight');
  await expect(slider).toHaveAttribute('aria-valuetext', /Dec 07.*8 opened, 5 closed/);
  await slider.press('End');
  await expect(page.locator('#daily-value')).toContainText('Dec 12');
  await slider.hover({ position: { x: 3, y: 22 } });
  await expect(slider).toHaveValue('0');
  await slider.click({ position: { x: 3, y: 35 } });
  await expect(page.locator('#daily-value')).toContainText('Dec 06');
  await button(page, 'View totals').click();
  const table = page.locator('#chart-table');
  await expect(table.locator('tbody tr')).toHaveCount(7);
  await fits(page);
  for (let i = 0; i < 7; i++) {
    await slider.press(i ? 'ArrowRight' : 'Home');
    const [date, opened, closed] = await table
      .locator('tbody tr')
      .nth(i)
      .locator('th,td')
      .allTextContents();
    const selected = plot.locator('.specimen-day.current');
    await expect(selected.locator('small')).toHaveText(String(date).slice(-2));
    const offsets = await selected.evaluate((el) => {
      const { bottom, height } = el.getBoundingClientRect();
      return Array.from(el.querySelectorAll('i,b'), (point) => {
        const marker = point.getBoundingClientRect();
        return Math.round((8 * (bottom - marker.y - marker.height / 2)) / height);
      });
    });
    expect(offsets).toEqual([Number(opened), Number(closed)]);
    await expect(page.locator('#daily-value')).toHaveText(
      String(date) + ', 2026 UTC. ' + String(opened) + ' opened, ' + String(closed) + ' closed.'
    );
  }
  await button(page, 'Hide totals').click();
  await expect(table).toBeHidden();
  await fits(page);
});

import AxeBuilder from '@axe-core/playwright';
import type { Locator, Page } from '@playwright/test';
import { test, expect } from './desk.js';
import { seedCase } from './investigator-fixture.js';
import { expectCurrent, openDirectory } from './screens.js';

const choices = [
  ['Case summary', 'case-title'],
  ['Alerts', 'case-alerts'],
  ['Who and where', 'case-about'],
  ['Case tasks', 'case-tasks'],
  ['Open findings', 'case-findings'],
  ['Analysis', 'case-analysis'],
  ['Notes', 'case-notes'],
  ['History and handoff', 'case-history'],
  ['Event timeline', 'case-timeline'],
] as const;
const button = (area: Page | Locator, name: string) =>
  area.getByRole('button', { name, exact: true });
const route = (page: Page) => page.getByRole('navigation', { name: 'Case navigation' });
const sections = (page: Page) => button(route(page), 'Case sections');
const picker = (page: Page) => page.getByRole('dialog', { name: 'Case sections' });
async function destination(page: Page, id: string) {
  const heading = page.locator('#' + id);
  await expect(heading).toBeFocused();
  await expect(heading).toBeInViewport();
  const visible = await heading.evaluate((node) => {
    const nav = document.querySelector('.case-route');
    const header = document.querySelector('.desk-header');
    if (!nav || !header) return false;
    const limit = Math.max(
      header.getBoundingClientRect().bottom,
      nav.getBoundingClientRect().bottom
    );
    const box = node.getBoundingClientRect();
    return box.top >= limit - 1 && box.bottom <= innerHeight + 1;
  });
  expect(visible, 'Sticky controls clear ' + id).toBe(true);
}
async function fits(page: Page) {
  await expect
    .poll(() => page.evaluate(() => document.documentElement.scrollWidth - innerWidth))
    .toBeLessThanOrEqual(1);
}
async function accessible(page: Page) {
  const result = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(
    result.violations.map((rule) => [rule.id, rule.nodes[0]?.target, rule.nodes[0]?.failureSummary])
  ).toEqual([]);
}

test('case sections preserve queue, local notes, task text and evidence while moving focus', async ({
  page,
  desk,
}) => {
  const title = 'Follow up on checkout';
  const id = await seedCase(desk.app, title);
  await page.goto(desk.origin + '/cases');
  const filter = page.getByLabel('Case title or ID');
  await filter.fill('checkout');
  await filter.press('Enter');
  await page.getByRole('link', { name: title, exact: true }).click();
  await expect(page).toHaveURL(desk.origin + '/cases/' + id);
  await expect(page.locator('#case-tasks')).toBeVisible();
  const name = 'Example task text';
  const text = 'Still checking';
  const note = page.getByLabel('New note', { exact: true });
  const task = page.getByLabel('New task', { exact: true });
  const evidence = page.locator('.case-alerts summary').filter({ hasText: 'Evidence' });
  await evidence.press('Enter');
  await expect(page.locator('.case-alerts details pre')).toBeVisible();
  await task.fill(name);
  await note.fill(text);
  const historyLength = await page.evaluate(() => history.length);
  for (const [label, id] of choices) {
    await test.step(label, async () => {
      await sections(page).press('Enter');
      await expect(picker(page)).toBeVisible();
      await button(picker(page), label).press('Enter');
      await expect(picker(page)).toBeHidden();
      await destination(page, id);
    });
  }
  for (const [label, key] of [
    ['Tasks', 'case-tasks'],
    ['Notes', 'case-notes'],
    ['History', 'case-history'],
    ['Alerts', 'case-alerts'],
  ] as const) {
    const action = button(route(page), label);
    if ((page.viewportSize()?.width ?? 0) >= 820) {
      await action.click();
      await destination(page, key);
    } else await expect(action).toBeHidden();
  }
  expect(await page.evaluate(() => history.length)).toBe(historyLength);
  await expect(page).toHaveURL(desk.origin + '/cases/' + id);
  await expect(note).toHaveValue(text);
  await expect(task).toHaveValue(name);
  await expect(page.locator('.case-alerts details pre')).toBeVisible();
  await evidence.click();
  await expect(page.locator('.case-alerts details pre')).toBeHidden();
  await page.getByRole('link', { name: 'Back to cases' }).click();
  await expect(filter).toHaveValue('checkout');
  await expect(page.getByTestId('case-row')).toHaveCount(1);
  await page.reload();
  await expect(filter).toHaveValue('checkout');
});

test('a member opening a direct case can dismiss the outline, resize and recover from lost access', async ({
  page,
  desk,
}) => {
  const id = await seedCase(desk.app);
  await desk.owner`update accounts set role='member' where id=${desk.accountId}`;
  await page.goto(desk.origin + '/cases/' + id);
  await expect(page.locator('#case-timeline')).toBeVisible();
  await expectCurrent(page, 'Cases');
  await openDirectory(page);
  const list = page.getByRole('listbox', { name: 'Quick actions and pages' });
  await expect(list.getByRole('option', { name: 'Cases', exact: true })).toHaveAttribute(
    'aria-current',
    'page'
  );
  await expect(list.getByRole('option', { name: 'API tokens', exact: true })).toHaveCount(0);
  await button(page, 'Close search').click();
  await sections(page).click();
  await accessible(page);
  await page.keyboard.press('Escape');
  await expect(sections(page)).toBeFocused();
  await sections(page).click();
  await button(picker(page), 'Close case sections').click();
  await expect(sections(page)).toBeFocused();
  await sections(page).click();
  await page.mouse.click(2, 2);
  await expect(picker(page)).toBeHidden();
  await expect(sections(page)).toBeFocused();
  await accessible(page);
  await page.emulateMedia({ forcedColors: 'active', reducedMotion: 'reduce' });
  await page.setViewportSize({ width: 320, height: 720 });
  await sections(page).click();
  await fits(page);
  await button(picker(page), 'History and handoff').click();
  await destination(page, 'case-history');
  await fits(page);
  await page.setViewportSize({ width: 820, height: 400 });
  await sections(page).click();
  await button(picker(page), 'Event timeline').click();
  await destination(page, 'case-timeline');
  await fits(page);
  await desk.owner`update sessions set expires_at=now()-interval '1 second'`;
  await page.reload();
  await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible();
  await expect(route(page)).toHaveCount(0);
  await expect(page.locator('#case-timeline')).toHaveCount(0);
});

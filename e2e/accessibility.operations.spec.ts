import AxeBuilder from '@axe-core/playwright';
import { test, expect, waitForDestination } from './desk.js';
import { items } from './screens.js';

for (const theme of ['light', 'dark'] as const) {
  test(
    'check dark UI accessibility under a ' + theme + ' device preference throughout the directory',
    async ({ page, desk }) => {
      test.setTimeout(180000);
      // Overlap the two readiness waits. Check each foreground page separately.
      const second = await page.context().newPage();
      try {
        const media = { colorScheme: theme, reducedMotion: 'reduce' } as const;
        await Promise.all([page.emulateMedia(media), second.emulateMedia(media)]);
        for (let i = 0; i < items.length; i += 2) {
          const batch = await Promise.all(
            items.slice(i, i + 2).map(({ name, title }, index) =>
              test.step('Load ' + title, async () => {
                const tab = index === 0 ? page : second;
                await tab.goto(desk.origin + '/' + name);
                const heading = tab.getByRole('heading', { level: 1, name: title, exact: true });
                await waitForDestination(heading);
                await expect(heading).toBeVisible();
                await expect(tab.locator('html')).toHaveCSS('color-scheme', 'dark');
                await tab.waitForLoadState('networkidle');
                await tab.evaluate(async () => {
                  await document.fonts.ready;
                });
                return { tab, title };
              })
            )
          );
          for (const { tab, title } of batch) {
            await test.step(title, async () => {
              await tab.bringToFront();
              const results = await new AxeBuilder({ page: tab })
                .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
                .analyze();
              const problems = results.violations.map((r) => ({
                rule: r.id,
                affected: r.nodes.length,
                first: r.nodes[0]?.target,
                reason: r.nodes[0]?.failureSummary,
              }));
              expect.soft(problems, theme + ' ' + title).toEqual([]);
            });
          }
        }
      } finally {
        await second.close();
      }
    }
  );
}

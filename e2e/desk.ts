import path from 'node:path';
import { test as base, expect, type Locator } from '@playwright/test';
import { type Sql, type withRuntimeTestDb, withRuntimeTestDbTemplate } from '@panoptes/db';
import { issueAdminSigninLink } from '@panoptes/capabilities/bootstrap';
import { ensureDetectionRows } from '@panoptes/capabilities';
import { startServer } from '../apps/api/src/server.js';

export { expect };

// Check for the destination as the screen replaces its loading state.
// Keep the original role, label and content assertions in the journey.
export async function waitForDestination(locator: Locator) {
  await expect
    .poll(() => locator.isVisible(), {
      intervals: [40, 75],
      message: 'Waiting for ' + locator.toString(),
    })
    .toBe(true);
}
interface Desk {
  app: Sql;
  owner: Sql;
  origin: string;
  accountId: string;
}
export const test = base.extend<{ desk: Desk }, { runJourney: typeof withRuntimeTestDb }>({
  runJourney: [
    // eslint-disable-next-line no-empty-pattern -- Playwright requires destructured fixture dependencies.
    async ({}, use) => {
      await withRuntimeTestDbTemplate(use);
    },
    { scope: 'worker' },
  ],
  desk: async ({ page, runJourney }, use) => {
    await runJourney(async (app, owner) => {
      await ensureDetectionRows(app);
      const server = await startServer({
        db: app,
        hostname: '127.0.0.1',
        port: 0,
        siteDir: path.resolve('apps/site/dist'),
        log: () => {},
      });
      const origin = 'http://127.0.0.1:' + server.port;
      try {
        const account = await issueAdminSigninLink(app, () => new Date(), {
          email: 'operator@example.test',
          display_name: 'Operator',
        });
        const session = await page.request.post(origin + '/api/v1/session', {
          // A later API check can coincide with this idle socket closing during the UI journey.
          headers: { origin, connection: 'close' },
          data: { signin_token: account.signin_token },
        });
        expect(session.ok()).toBe(true);
        expect(session.headers().connection).toBe('close');
        await use({ app, owner, origin, accountId: account.account_id });
      } finally {
        await server.stop(1000);
      }
    });
  },
});

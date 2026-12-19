import { defineConfig } from '@playwright/test';
export default defineConfig({
  testDir: '.',
  testMatch: '*.operations.spec.ts',
  workers: 2,
  timeout: 75_000,
  outputDir: '../test-results/operations',
  reporter: 'list',
  use: { trace: 'off', screenshot: 'off', video: 'off' },
  projects: [
    { name: 'desktop', use: { viewport: { width: 1440, height: 950 } } },
    { name: 'tablet', use: { viewport: { width: 820, height: 1080 } } },
    { name: 'phone', use: { viewport: { width: 390, height: 844 } } },
  ],
});

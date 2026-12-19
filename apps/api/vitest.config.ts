import { defineConfig } from 'vitest/config';
export default defineConfig({
  test: { testTimeout: 30000, maxWorkers: 3, include: ['src/**/*.test.ts'] },
});

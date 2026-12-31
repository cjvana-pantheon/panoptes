import { defineConfig } from 'vitest/config';
export default defineConfig({
  test: { include: ['scripts/**/*.test.ts', 'sensor/**/*.test.ts'], testTimeout: 30000 },
});

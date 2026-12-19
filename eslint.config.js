import { join } from 'node:path';
import js from '@eslint/js';
import { defineConfig, includeIgnoreFile } from 'eslint/config';
import tseslint from 'typescript-eslint';
export default defineConfig(
  includeIgnoreFile(join(import.meta.dirname, '.gitignore'), { gitignoreResolution: true }),
  { ignores: ['vendor/cloudflare-security-audit-skill/**'] },
  js.configs.recommended,
  {
    files: ['scripts/*.mjs'],
    languageOptions: {
      globals: {
        process: 'readonly',
        console: 'readonly',
        Buffer: 'readonly',
        URL: 'readonly',
        fetch: 'readonly',
      },
    },
  },
  {
    files: ['**/*.{ts,tsx,mts}'],
    extends: [tseslint.configs.recommendedTypeChecked],
    languageOptions: {
      // The root scripts and test clients need both Node and DOM declarations.
      parserOptions: { project: './tsconfig.json', tsconfigRootDir: import.meta.dirname },
    },
  },
  {
    // Server workspaces share compiler options. Use one type graph instead
    // of rebuilding the same libraries and registries for every consumer.
    files: ['apps/{api,scanner,worker}/**/*.{ts,tsx}', 'packages/**/*.{ts,tsx}'],
    languageOptions: { parserOptions: { project: './tsconfig.eslint.json' } },
  },
  {
    files: ['apps/site/**/*.{ts,tsx}'],
    languageOptions: { parserOptions: { project: './apps/site/tsconfig.json' } },
  }
);

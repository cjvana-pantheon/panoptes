import { spawnSync } from 'node:child_process';
import { mkdtemp, rm, writeFile, mkdir } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { expect, it } from 'vitest';

const modules = createRequire(import.meta.url);

it('reports only failed source locations during an isolated browser rehearsal', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'panoptes-reporter-'));
  try {
    await mkdir(join(directory, 'e2e'));
    await writeFile(
      join(directory, 'playwright.config.cjs'),
      "module.exports = { projects: [{ name: 'phone' }], workers: 1, testMatch: '**/*.operations.spec.ts' };"
    );
    const good =
      'import {test,expect} from ' + JSON.stringify(modules.resolve('@playwright/test')) + ';\n';
    const example =
      good +
      [
        "test('private title', () => {",
        "  console.log('raw content');",
        "  expect('private failure').toBe('expected');",
        '});',
        "test('success', () => { expect(3).toBe(3); });",
      ].join('\n');
    await writeFile(join(directory, 'e2e', 'example.operations.spec.ts'), example);
    await writeFile(
      join(directory, 'e2e', 'a.operations.spec.ts'),
      good + "test.skip('skip', () => {});"
    );
    const result = spawnSync(
      process.execPath,
      [
        modules.resolve('@playwright/test/cli'),
        'test',
        '--reporter=' + resolve('infra/actions/trial-report.mjs'),
      ],
      { cwd: directory, encoding: 'utf8', timeout: 15000 }
    );
    expect(result.status).toBe(1);
    expect(result.stdout.trim()).toBe('case-p-2-2-4-expect');
    expect(result.stderr).not.toMatch(/raw content|private failure|private title/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

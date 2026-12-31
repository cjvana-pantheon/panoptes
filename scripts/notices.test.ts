import { spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

// Only replace pnpm's dependency list. Run the real notice command against
// a small workspace, including its platform package, in an unrelated folder.
describe.runIf(process.platform !== 'win32')('Codex notices', () => {
  let root: string;
  afterEach(() => {
    if (root) rmSync(root, { recursive: true, force: true });
  });

  function example(
    release: string,
    platformRelease = release + '-' + process.platform + '-' + process.arch
  ) {
    root = mkdtempSync(join(tmpdir(), 'desk-notices-'));
    const file = (path: string, contents: string) => writeFileSync(join(root, path), contents);
    mkdirSync(join(root, 'scripts'));
    mkdirSync(join(root, 'apps/api'), { recursive: true });
    mkdirSync(join(root, 'vendor/cloudflare-security-audit-skill'), { recursive: true });
    cpSync('scripts/notices.mjs', join(root, 'scripts/notices.mjs'));
    cpSync('third-party/codex', join(root, 'third-party/codex'), { recursive: true });
    cpSync('third-party/scanner', join(root, 'third-party/scanner'), { recursive: true });
    cpSync(
      'vendor/cloudflare-security-audit-skill/LICENSE',
      join(root, 'vendor/cloudflare-security-audit-skill/LICENSE')
    );
    cpSync(
      'vendor/cloudflare-security-audit-skill/manifest.json',
      join(root, 'vendor/cloudflare-security-audit-skill/manifest.json')
    );
    file('LICENSE', 'Example');
    file('apps/api/package.json', JSON.stringify({ dependencies: { '@openai/codex': release } }));
    function dependency(path: string, name: string, version: string) {
      const dir = join(root, path);
      mkdirSync(dir, { recursive: true });
      file(path + '/package.json', JSON.stringify({ name, version, license: 'Apache-2.0' }));
      return { path: dir, from: name, version };
    }
    const cli = dependency('cli', '@openai/codex', release);
    const native = dependency('native', '@openai/codex', platformRelease);
    const arch = '@openai/codex-' + process.platform + '-' + process.arch;
    for (const name of ['vite', 'tailwindcss']) {
      const path = 'apps/site/node_modules/' + name;
      dependency(path, name, '1.0.0');
      file(path + '/LICENSE', 'Example');
    }
    const packages = (alias: typeof native | null) => {
      const optionalDependencies = alias ? { [arch]: alias } : {};
      const dependencies = { '@openai/codex': { ...cli, optionalDependencies } };
      file(
        'tree.json',
        JSON.stringify([{ name: '@panoptes/site' }, { name: '@panoptes/api', dependencies }])
      );
    };
    packages(native);
    writeFileSync(join(root, 'pnpm'), '#!/bin/sh\ncat tree.json\n', { mode: 0o700 });
    const run = (...args: string[]) =>
      spawnSync(process.execPath, [join(root, 'scripts/notices.mjs'), ...args], {
        encoding: 'utf8',
        env: { ...process.env, PATH: root + delimiter + process.env.PATH },
        timeout: 10_000,
      });
    return { run, file, packages, cli };
  }

  it.each(['0.162.0', '0.175.0', '0.177.1', '0.180.0'])('verifies one notice for %s', (release) => {
    const { run } = example(release);
    expect(run('--check').status).toBe(0);
    const output = join(root, 'apps/site/dist/NOTICE.txt');
    mkdirSync(join(root, 'apps/site/dist'));
    expect(run().status).toBe(0);
    const notice = readFileSync(output, 'utf8');
    expect(notice.match(/@openai\/codex@/g)).toHaveLength(1);
    expect(notice).toContain('@openai/codex@' + release + ' (Apache-2.0)');
    expect(notice).toContain('opengrep@2.2.0 (LGPL-2.1)');
    expect(notice).toContain('gitleaks@8.30.1 (MIT)');
    expect(notice).toContain('kingfisher@2.23.0 (Apache-2.0)');
    expect(notice).toContain('trivy@0.77.0 (Apache-2.0)');
    expect(notice).toContain('syft@1.58.0 (Apache-2.0)');
    expect(notice).toContain('osv-scanner@2.8.0 (Apache-2.0)');
    expect(notice).toContain('zizmor@1.33.1 (MIT)');
    expect(notice).toContain('actionlint@1.7.12 (MIT)');
    expect(notice).toContain('nuclei@3.11.1 (MIT)');
    expect(notice).toContain('cloudflare/security-audit-skill@ff8913c (MIT)');
    expect(notice).toContain('Copyright (c) 2025-2026 Cloudflare, Inc.');
    for (const file of [
      'codex/LICENSE',
      'codex/NOTICE',
      'scanner/opengrep-LICENSE',
      'scanner/gitleaks-LICENSE',
      'scanner/kingfisher-LICENSE',
      'scanner/kingfisher-NOTICE',
      'scanner/trivy-LICENSE',
      'scanner/trivy-NOTICE',
      'scanner/syft-LICENSE',
      'scanner/osv-scanner-LICENSE',
      'scanner/zizmor-LICENSE',
      'scanner/actionlint-LICENSE',
      'scanner/nuclei-LICENSE',
    ])
      expect(notice).toContain(
        readFileSync('third-party/' + file, 'utf8')
          .replace(/\r\n/g, '\n')
          .trim()
      );
    writeFileSync(output, 'existing build');
    expect(run('--check').status).toBe(0);
    expect(readFileSync(output, 'utf8')).toBe('existing build');
  });

  it.each([
    ['0.999.0', undefined],
    ['0.177.2', undefined],
    ['0.177.1', '0.175.0-' + process.platform + '-' + process.arch],
    ['0.175.0', '0.162.0-' + process.platform + '-' + process.arch],
    ['0.162.0', '0.162.0-snapshot'],
  ])('rejects unreviewed or mixed versions %s and %s', (release, platform) => {
    const { run } = example(release, platform);
    for (const result of [run('--check'), run()]) {
      expect(result.status).toBe(1);
      expect(result.stderr).toContain(
        platform === undefined
          ? 'Review NOTICE and LICENSE'
          : 'Expected @openai/codex@' + release + '-'
      );
    }
  });

  it.each(['cli', 'native'])('requires a new review when %s licensing changes', (pkg) => {
    const { run, file } = example('0.177.1');
    const path = pkg + '/package.json';
    const manifest = JSON.parse(readFileSync(join(root, path), 'utf8')) as Record<string, unknown>;
    file(path, JSON.stringify({ ...manifest, license: 'MIT' }));
    for (const result of [run('--check'), run()]) {
      expect(result.status).toBe(1);
      expect(result.stderr).toContain('Review NOTICE and LICENSE');
    }
  });

  it.each([
    'codex/LICENSE',
    'codex/NOTICE',
    'scanner/opengrep-LICENSE',
    'scanner/gitleaks-LICENSE',
    'scanner/kingfisher-LICENSE',
    'scanner/kingfisher-NOTICE',
    'scanner/trivy-LICENSE',
    'scanner/trivy-NOTICE',
    'scanner/syft-LICENSE',
    'scanner/osv-scanner-LICENSE',
    'scanner/zizmor-LICENSE',
    'scanner/actionlint-LICENSE',
    'scanner/nuclei-LICENSE',
  ])('rejects changes to the reviewed %s', (name) => {
    const { file, run } = example('0.175.0');
    file('third-party/' + name, 'New text');
    const result = run('--check');
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('Review third-party/' + name);
  });

  it('rejects tampering with the vendored Cloudflare audit skill license', () => {
    const { file, run } = example('0.175.0');
    file('vendor/cloudflare-security-audit-skill/LICENSE', 'Modified license');
    const result = run('--check');
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('vendor/cloudflare-security-audit-skill/LICENSE');
  });

  it.each(['absent', 'wrapper', 'metadata', 'partial notice'])(
    'stops on %s packaging',
    (problem) => {
      const { run, file, packages, cli } = example('0.175.0');
      if (problem === 'absent') packages(null);
      if (problem === 'wrapper') packages(cli);
      if (problem === 'metadata')
        file('native/package.json', readFileSync(join(root, 'cli/package.json'), 'utf8'));
      if (problem === 'partial notice') file('cli/LICENSE', 'License text only');
      for (const result of [run('--check'), run()]) {
        expect(result.status).toBe(1);
        expect(result.stderr).toContain(
          problem === 'partial notice'
            ? 'Review NOTICE and LICENSE'
            : 'Expected @openai/codex@0.175.0-'
        );
      }
    }
  );
});

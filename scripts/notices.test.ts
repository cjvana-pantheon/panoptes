import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { pathToFileURL } from 'node:url';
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
    cpSync('scripts/scanner-notices.mjs', join(root, 'scripts/scanner-notices.mjs'));
    cpSync('scripts/scanner-notices-data.mjs', join(root, 'scripts/scanner-notices-data.mjs'));
    cpSync('scripts/entrypoint.mjs', join(root, 'scripts/entrypoint.mjs'));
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

  function scannerExample() {
    const base = example('0.180.0');
    mkdirSync(join(root, 'apps/site/dist'));
    expect(base.run().status).toBe(0);
    const input = join(root, 'apps/site/dist/NOTICE.txt');
    const output = join(root, 'scanner-NOTICE.txt');
    const manifestPath = join(root, 'scanner-versions.json');
    const tools: Record<string, { repo: string; tag: string; license: string; sha256: string }> =
      {};
    for (const [name, repo, tag, license] of [
      ['opengrep', 'opengrep/opengrep', 'v2.3.0', 'LGPL-2.1'],
      ['gitleaks', 'gitleaks/gitleaks', 'v8.30.1', 'MIT'],
      ['kingfisher', 'mongodb/kingfisher', 'v2.25.0', 'Apache-2.0'],
      ['trivy', 'aquasecurity/trivy', 'v0.77.0', 'Apache-2.0'],
      ['syft', 'anchore/syft', 'v1.58.0', 'Apache-2.0'],
      ['osv-scanner', 'google/osv-scanner', 'v2.8.1', 'Apache-2.0'],
      ['zizmor', 'zizmorcore/zizmor', 'v1.34.0', 'MIT'],
      ['actionlint', 'rhysd/actionlint', 'v1.7.12', 'MIT'],
      ['nuclei', 'projectdiscovery/nuclei', 'v3.12.0', 'MIT'],
    ] as const)
      tools[name] = { repo, tag, license, sha256: 'a'.repeat(64) };
    const manifest = { tools };
    writeFileSync(output, 'preserved artifact');
    const run = (entry = join(root, 'scripts/scanner-notices.mjs')) => {
      writeFileSync(manifestPath, JSON.stringify(manifest));
      return spawnSync(
        process.execPath,
        [entry, '--manifest', manifestPath, '--input', input, '--output', output],
        {
          encoding: 'utf8',
          timeout: 10_000,
        }
      );
    };
    return { ...base, input, output, manifest, run };
  }

  it.each(['current', 'older'])(
    'uses exact %s reviewed scanner identities without changing license text',
    (release) => {
      const fixture = scannerExample();
      const original = readFileSync(fixture.input, 'utf8');
      if (release === 'older') {
        for (const [name, tag] of Object.entries({
          opengrep: 'v2.2.0',
          kingfisher: 'v2.23.0',
          'osv-scanner': 'v2.8.0',
          zizmor: 'v1.33.1',
          nuclei: 'v3.11.1',
        }))
          fixture.manifest.tools[name]!.tag = tag;
      }
      const result = fixture.run();
      expect(result.status, result.stderr).toBe(0);
      expect(result.stdout).toContain('9 reviewed release tags');
      const notice = readFileSync(fixture.output, 'utf8');
      for (const [name, tool] of Object.entries(fixture.manifest.tools)) {
        expect(notice).toContain(`${name}@${tool.tag.slice(1)} (${tool.license})`);
        expect(notice).toContain(
          `Reviewed release: https://github.com/${tool.repo}/releases/tag/${tool.tag}`
        );
        expect(notice).toContain(`Release asset SHA-256: ${tool.sha256}`);
        expect(notice).toContain(
          readFileSync(join(root, 'third-party/scanner', `${name}-LICENSE`), 'utf8').trim()
        );
      }
      for (const name of ['kingfisher', 'trivy'])
        expect(notice).toContain(
          readFileSync(join(root, 'third-party/scanner', `${name}-NOTICE`), 'utf8').trim()
        );
      expect(readFileSync(fixture.input, 'utf8')).toBe(original);
      const linked = join(root, 'scanner-notices-linked.mjs');
      symlinkSync(join(root, 'scripts/scanner-notices.mjs'), linked);
      expect(fixture.run(linked).status).toBe(0);
      expect(readFileSync(fixture.output, 'utf8')).toBe(notice);
    }
  );

  it.each([
    'unknown tag',
    'missing tag',
    'missing engine',
    'unexpected engine',
    'digest',
    'repository identity',
    'license identity',
    'license text',
    'base section',
  ])('refuses scanner %s and preserves the existing output', (problem) => {
    const fixture = scannerExample();
    if (problem === 'unknown tag') fixture.manifest.tools.opengrep!.tag = 'v999.0.0';
    if (problem === 'missing tag') delete (fixture.manifest.tools.opengrep as { tag?: string }).tag;
    if (problem === 'missing engine') delete fixture.manifest.tools.opengrep;
    if (problem === 'unexpected engine')
      fixture.manifest.tools.extra = {
        repo: 'example/tool',
        tag: 'v1.0.0',
        license: 'MIT',
        sha256: 'a'.repeat(64),
      };
    if (problem === 'digest') fixture.manifest.tools.opengrep!.sha256 = 'invalid';
    if (problem === 'repository identity') fixture.manifest.tools.opengrep!.repo = 'example/tool';
    if (problem === 'license identity') fixture.manifest.tools.opengrep!.license = 'MIT';
    if (problem === 'license text')
      fixture.file('third-party/scanner/opengrep-LICENSE', 'tampered');
    if (problem === 'base section') writeFileSync(fixture.input, 'incomplete');
    const result = fixture.run();
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(
      problem === 'unknown tag' || problem === 'unexpected engine'
        ? 'Review the exact upstream LICENSE and NOTICE'
        : problem === 'missing tag' || problem === 'missing engine'
          ? 'Missing resolved tag'
          : ['digest', 'repository identity', 'license identity'].includes(problem)
            ? 'Invalid resolved release identity or digest'
            : problem === 'license text'
              ? 'Review third-party/scanner/opengrep-LICENSE'
              : 'exactly one verified opengrep license section'
    );
    expect(readFileSync(fixture.output, 'utf8')).toBe('preserved artifact');
  });

  it('imports the scanner renderer without executing CLI work when argv names no real file', () => {
    example('0.180.0');
    const url = pathToFileURL(join(root, 'scripts/scanner-notices.mjs')).href;
    const result = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        `process.argv[1] = '/does-not-exist'; await import(${JSON.stringify(url)});`,
      ],
      { encoding: 'utf8', timeout: 10_000 }
    );
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toBe('');
    expect(result.stderr).toBe('');
  });

  it('preserves newly reviewed license text containing replacement metacharacters', () => {
    const fixture = scannerExample();
    const file = join(root, 'third-party/scanner/opengrep-LICENSE');
    const original = readFileSync(file, 'utf8');
    const updated = original + "\nSynthetic literal values: $& $` $' $$\n";
    fixture.file('third-party/scanner/opengrep-LICENSE', updated);
    const metadata = readFileSync(join(root, 'scripts/scanner-notices-data.mjs'), 'utf8');
    const oldHash = createHash('sha256').update(original).digest('hex');
    const newHash = createHash('sha256').update(updated).digest('hex');
    fixture.file('scripts/scanner-notices-data.mjs', metadata.replace(oldHash, newHash));
    writeFileSync(
      fixture.input,
      readFileSync(fixture.input, 'utf8').replace(
        'opengrep@2.2.0 (LGPL-2.1)\n\n' + original.trim(),
        () => 'opengrep@2.2.0 (LGPL-2.1)\n\n' + updated.trim()
      )
    );
    const result = fixture.run();
    expect(result.status, result.stderr).toBe(0);
    expect(readFileSync(fixture.output, 'utf8')).toContain(updated.trim());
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

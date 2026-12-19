// Each parser on a small fixture shaped like the real file (acme.example's lockfiles, read from
// origin/staging on 2026-12-10, cut down), and the file names the inventory reads.

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  type ParsedItem,
  cleanItems,
  parseCargoLock,
  parseDenoLock,
  parseDenoManifest,
  parseDockerfile,
  parseNvmrc,
  parsePackageJson,
  parsePackageLock,
  parsePnpmLock,
  parsePnpmWorkspace,
  parsePoetryLock,
  parseRequirements,
  parseRustToolchain,
  parseUvLock,
  parseWorkflow,
  parserFor,
  pnpmKey,
} from './parse.js';

const FIXTURES = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures');

function fixture(name: string): string {
  return readFileSync(path.join(FIXTURES, `${name}.fixture`), 'utf8');
}

/** Items as [ecosystem, kind, package, version] tuples, for compact comparison. */
function tuples(items: readonly ParsedItem[]): string[][] {
  return items.map((item) => [item.ecosystem, item.kind, item.package, item.version]);
}

describe('pnpm', () => {
  it('reads every document of a pnpm 12 lockfile, with its patches', () => {
    expect(tuples(parsePnpmLock(fixture('pnpm-lock.yaml')))).toEqual([
      ['npm', 'dependency', '@pnpm/exe', '12.3.4'],
      ['npm', 'dependency', '@babel/code-frame', '7.29.17'],
      ['npm', 'dependency', 'lodash', '4.17.20'],
      ['npm', 'dependency', 'glob', '14.0.7'],
      ['npm', 'patch', 'node-gyp', '12.4.0'],
    ]);
  });

  it('reads package keys of lockfiles 5, 6 and 9', () => {
    expect(pnpmKey('lodash@4.17.21')).toEqual({ name: 'lodash', version: '4.17.21' });
    expect(pnpmKey('/@babel/core@7.0.0(supports-color@8.1.1)')).toEqual({
      name: '@babel/core',
      version: '7.0.0',
    });
    expect(pnpmKey('/lodash/4.17.21')).toEqual({ name: 'lodash', version: '4.17.21' });
  });

  it('reads workspace overrides (scoped to a parent or not) and patched dependencies', () => {
    const items = parsePnpmWorkspace(fixture('pnpm-workspace.yaml'));
    expect(items).toEqual([
      {
        ecosystem: 'npm',
        kind: 'override',
        package: 'raw-body',
        version: '4.0.0',
        attrs: { selector: '', parent: '@modelcontextprotocol/sdk' },
      },
      {
        ecosystem: 'npm',
        kind: 'override',
        package: 'glob',
        version: '14.0.7',
        attrs: { selector: '>=10.2.0 <14.0.7' },
      },
      {
        ecosystem: 'npm',
        kind: 'override',
        package: 'protobufjs',
        version: '7.6.3',
        attrs: { selector: '' },
      },
      {
        ecosystem: 'npm',
        kind: 'patch',
        package: 'app-builder-lib',
        version: '26.15.3',
        attrs: { patch_file: 'patches/app-builder-lib@26.15.3.patch' },
      },
      {
        ecosystem: 'npm',
        kind: 'patch',
        package: 'node-gyp',
        version: '12.4.0',
        attrs: { patch_file: 'patches/node-gyp@12.4.0.patch' },
      },
    ]);
  });
});

describe('the other lockfiles', () => {
  it('reads package-lock.json, nested copies included, links and the root left out', () => {
    expect(tuples(parsePackageLock(fixture('package-lock.json')))).toEqual([
      ['npm', 'dependency', 'left-pad', '1.3.0'],
      ['npm', 'dependency', '@types/node', '24.1.0'],
      ['npm', 'dependency', 'left-pad', '1.1.0'],
      ['npm', 'dependency', 'local', '0.0.1'],
    ]);
  });

  it('reads deno.lock: npm and JSR packages and npm packages and modules by URL', () => {
    expect(tuples(cleanItems(parseDenoLock(fixture('deno.lock'))))).toEqual([
      ['npm', 'dependency', 'chalk', '5.3.0'],
      ['npm', 'dependency', 'react-dom', '18.2.0'],
      ['jsr', 'dependency', '@std/path', '1.0.8'],
      ['npm', 'dependency', '@supabase/supabase-js', '2.101.1'],
      ['npm', 'dependency', 'zod', '3.24.1'],
      ['deno', 'dependency', 'std', '0.168.0'],
    ]);
  });

  it('reads deno.json, deno.jsonc (with comments and trailing commas), and import_map.json pins', () => {
    const denoJsonc = [
      '{',
      '  // Edge function import map with pinned npm, jsr, esm.sh and deno.land entries',
      '  "imports": {',
      '    "@acme/show-domain": "./_shared/_show-domain/index.ts",',
      '    "supabase": "npm:@supabase/supabase-js@2.101.1",',
      '    "zod": "npm:zod@^3.24.1",',
      '    "@std/path": "jsr:@std/path@1.0.8",',
      '    "stripe": "https://esm.sh/stripe@17.3.0?target=deno",',
      '    "std/http": "https://deno.land/std@0.224.0/http/server.ts",',
      '  },',
      '  /* Scoped override */',
      '  "scopes": {',
      '    "https://esm.sh/": {',
      '      "lodash": "https://esm.sh/v135/lodash@4.17.20/merge.js",',
      '    },',
      '  },',
      '}',
    ].join('\n');
    const items = cleanItems(parseDenoManifest(denoJsonc));
    expect(tuples(items)).toEqual([
      ['npm', 'dependency', '@supabase/supabase-js', '2.101.1'],
      ['npm', 'dependency', 'zod', '^3.24.1'],
      ['jsr', 'dependency', '@std/path', '1.0.8'],
      ['npm', 'dependency', 'stripe', '17.3.0'],
      ['deno', 'dependency', 'std', '0.224.0'],
      ['npm', 'dependency', 'lodash', '4.17.20'],
    ]);
    expect(items.find((i) => i.package === 'zod')?.attrs).toMatchObject({ pinned: false });
    expect(items.find((i) => i.package === '@supabase/supabase-js')?.attrs).toEqual({
      via: 'deno_manifest',
    });
  });

  it('reads Cargo.lock, uv.lock and poetry.lock without the projects own packages', () => {
    expect(tuples(parseCargoLock(fixture('Cargo.lock')))).toEqual([
      ['cargo', 'dependency', 'itoa', '1.0.19'],
    ]);
    expect(tuples(parseUvLock(fixture('uv.lock')))).toEqual([
      ['pypi', 'dependency', 'numpy', '2.5.5'],
    ]);
    expect(tuples(parsePoetryLock(fixture('poetry.lock')))).toEqual([
      ['pypi', 'dependency', 'requests', '2.31.0'],
    ]);
  });

  it('marks a crate fetched from git, so no registry is asked about it', () => {
    const lock = [
      '[[package]]',
      'name = "from-registry"',
      'version = "1.0.0"',
      'source = "registry+https://github.com/rust-lang/crates.io-index"',
      '',
      '[[package]]',
      'name = "from-git"',
      'version = "0.3.0"',
      'source = "git+https://github.com/o/from-git?branch=main#abc123"',
    ].join(String.fromCharCode(10));
    expect(parseCargoLock(lock)).toEqual([
      { ecosystem: 'cargo', kind: 'dependency', package: 'from-registry', version: '1.0.0' },
      {
        ecosystem: 'cargo',
        kind: 'dependency',
        package: 'from-git',
        version: '0.3.0',
        attrs: { git: true },
      },
    ]);
  });

  it('reads requirements pins, and other specifiers as unpinned', () => {
    expect(parseRequirements(fixture('requirements-dev.txt'))).toEqual([
      { ecosystem: 'pypi', kind: 'dependency', package: 'numpy', version: '2.5.5' },
      { ecosystem: 'pypi', kind: 'dependency', package: 'Django', version: '4.2.7' },
      {
        ecosystem: 'pypi',
        kind: 'dependency',
        package: 'requests',
        version: '>=2.31,<3',
        attrs: { pinned: false },
      },
      {
        ecosystem: 'pypi',
        kind: 'dependency',
        package: 'flask',
        version: '*',
        attrs: { pinned: false },
      },
    ]);
  });
});

describe('pins, images and runtimes', () => {
  it('reads workflow uses: pins, SHA pins at their commented version, docker images', () => {
    expect(parseWorkflow(fixture('workflows/ci.yml'))).toEqual([
      {
        ecosystem: 'github_actions',
        kind: 'action',
        package: 'acme-org/shared',
        version: 'v2.1.0',
        attrs: { pinned_by_sha: false },
      },
      {
        ecosystem: 'github_actions',
        kind: 'action',
        package: 'actions/checkout',
        version: 'v4.2.2',
        attrs: { pinned_by_sha: true, sha: '11bd71901bbe5b1630ceea73d27597364c9af683' },
      },
      {
        ecosystem: 'github_actions',
        kind: 'action',
        package: 'actions/setup-node',
        version: 'v4',
        attrs: { pinned_by_sha: false },
      },
      {
        ecosystem: 'github_actions',
        kind: 'action',
        package: 'github/codeql-action',
        version: 'v3.27.0',
        attrs: { pinned_by_sha: false },
      },
      { ecosystem: 'docker', kind: 'image', package: 'ghcr.io/example/tool', version: '1.2.3' },
    ]);
  });

  it('reads Dockerfile FROM images with ARG defaults, not stages or scratch', () => {
    expect(tuples(parseDockerfile(fixture('docker-sample')))).toEqual([
      [
        'docker',
        'image',
        'node',
        '24-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f',
      ],
      ['docker', 'image', 'registry.example.com:5000/team/base', 'latest'],
      ['docker', 'image', 'denoland/deno', '2.9.5'],
    ]);
  });

  it('reads runtime versions from .nvmrc, package.json and rust-toolchain files', () => {
    expect(tuples(parseNvmrc('24.11.1\n'))).toEqual([['runtime', 'runtime', 'node', '24.11.1']]);
    expect(
      tuples(
        parsePackageJson(
          JSON.stringify({ engines: { node: '>=24' }, packageManager: 'pnpm@12.3.4+sha512.abc' })
        )
      )
    ).toEqual([
      ['runtime', 'runtime', 'node', '>=24'],
      ['runtime', 'runtime', 'pnpm', '12.3.4'],
    ]);
    expect(
      tuples(parseRustToolchain('[toolchain]\nchannel = "1.96.0"\nprofile = "minimal"\n'))
    ).toEqual([['runtime', 'runtime', 'rust', '1.96.0']]);
    expect(tuples(parseRustToolchain('stable\n'))).toEqual([
      ['runtime', 'runtime', 'rust', 'stable'],
    ]);
  });
});

describe('parserFor', () => {
  it('reads the files the brief names, and nothing under node_modules', () => {
    for (const [file, parser] of [
      ['pnpm-lock.yaml', parsePnpmLock],
      ['tools/canary/pnpm-lock.yaml', parsePnpmLock],
      ['pnpm-workspace.yaml', parsePnpmWorkspace],
      ['package-lock.json', parsePackageLock],
      ['deno.lock', parseDenoLock],
      ['supabase/functions/deno.json', parseDenoManifest],
      ['supabase/functions/deno.jsonc', parseDenoManifest],
      ['supabase/functions/import_map.json', parseDenoManifest],
      ['apps/engine/Cargo.lock', parseCargoLock],
      ['tools/ml/uv.lock', parseUvLock],
      ['poetry.lock', parsePoetryLock],
      ['tools/ml/requirements-source-v4.txt', parseRequirements],
      ['.github/workflows/ci.yml', parseWorkflow],
      ['apps/assistant-worker/Dockerfile', parseDockerfile],
      ['Dockerfile.dev', parseDockerfile],
      ['build/api.Dockerfile', parseDockerfile],
      ['containers/k6/Containerfile', parseDockerfile],
      ['Containerfile.dev', parseDockerfile],
      ['containers/devcheck/tools.Containerfile', parseDockerfile],
      ['.nvmrc', parseNvmrc],
      ['apps/hub/package.json', parsePackageJson],
      ['rust-toolchain.toml', parseRustToolchain],
    ] as const) {
      expect({ file, found: parserFor(file) === parser }).toEqual({ file, found: true });
    }
    for (const file of [
      'node_modules/x/package.json',
      'README.md',
      'apps/assistant-worker/Dockerfile.dockerignore',
      'containers/k6/Containerfile.dockerignore',
      'docs/Containerfiles.md',
      'docs/.github/workflows/x.yml',
      'requirements.in',
      // Test data names what a test feeds a parser, not what the repository runs.
      'apps/worker/src/inventory/fixtures/pnpm-lock.yaml',
      'tests/__fixtures__/app/package-lock.json',
      'pkg/testdata/Cargo.lock',
    ]) {
      expect({ file, parser: parserFor(file) }).toEqual({ file, parser: undefined });
    }
  });

  it('reads a YAML map of very many keys in time that grows with the file, not its square', () => {
    // 25,000 overrides in about a megabyte took 10.8 seconds while every key was compared with
    // every key before it.
    const lines = ['overrides:'];
    for (let n = 0; n < 25_000; n += 1)
      lines.push(`  "parent-${String(n)}>child-${String(n)}@1": 2.0.${String(n)}`);
    const started = performance.now();
    const items = parsePnpmWorkspace(`${lines.join('\n')}\n`);
    const elapsed = performance.now() - started;
    expect(items).toHaveLength(25_000);
    expect(elapsed).toBeLessThan(3_000);
    // The same key twice is read as the YAML gives it last, not refused.
    expect(tuples(parsePnpmWorkspace('overrides:\n  a: 1.0.0\n  a: 2.0.0\n'))).toEqual([
      ['npm', 'override', 'a', '2.0.0'],
    ]);
  });

  it('refuses a file it cannot read', () => {
    expect(() => parsePnpmLock('a: [')).toThrow();
    expect(() => parsePackageLock('{')).toThrow();
    expect(() => parseCargoLock('[[package]')).toThrow();
  });

  it('drops values it cannot store and repeats', () => {
    const nul = String.fromCharCode(0);
    expect(
      cleanItems([
        { ecosystem: 'npm', kind: 'dependency', package: 'a', version: '1.0.0' },
        { ecosystem: 'npm', kind: 'dependency', package: 'a', version: '1.0.0' },
        { ecosystem: 'npm', kind: 'dependency', package: `b${nul}`, version: '1.0.0' },
        { ecosystem: 'npm', kind: 'dependency', package: 'c'.repeat(301), version: '1.0.0' },
      ])
    ).toEqual([{ ecosystem: 'npm', kind: 'dependency', package: 'a', version: '1.0.0' }]);
  });

  // What a jsonb column refuses: a NUL, and half of a surrogate pair. A lockfile can put either
  // in the text an item keeps beside its name and version.
  const nul = String.fromCharCode(0);
  const face = String.fromCodePoint(0x1f600);
  function storableAttrs(items: readonly ParsedItem[]): boolean {
    const texts = items.flatMap((item) =>
      Object.values(item.attrs ?? {}).flatMap((value) =>
        typeof value === 'string' ? [value] : Array.isArray(value) ? value : []
      )
    );
    return texts.every((text) => !text.includes(nul) && text.isWellFormed() && text.length <= 300);
  }

  it('keeps no NUL from a package-lock path in what an item carries', () => {
    const lock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { dependencies: { ok: '1.0.0' } },
        [`node_modules/a${nul}b/node_modules/ok`]: { version: '1.0.0' },
      },
    });
    const raw = parsePackageLock(lock);
    // The parser itself hands the path on as the file gives it.
    expect(JSON.stringify(raw)).toContain('u0000');
    const items = cleanItems(raw);
    expect(tuples(items)).toEqual([['npm', 'dependency', 'ok', '1.0.0']]);
    expect(storableAttrs(items)).toBe(true);
    expect(items[0]?.attrs?.dep_path).toBe('. > ab > ok');
  });

  it('cuts a long path on a character, never through a surrogate pair', () => {
    const pad = 'p'.repeat(295 - '. > '.length);
    const lock = JSON.stringify({
      lockfileVersion: 3,
      packages: { [`node_modules/${pad}${face}${face}${face}/node_modules/ok2`]: { version: '1' } },
    });
    const items = cleanItems(parsePackageLock(lock));
    expect(tuples(items)).toEqual([['npm', 'dependency', 'ok2', '1']]);
    expect(storableAttrs(items)).toBe(true);
    expect(items[0]?.attrs?.dep_path).toBe(`. > ${pad}${face}${face}`);
  });

  it('keeps no NUL from a pnpm importer name, an override or a patch file', () => {
    const lock = [
      "lockfileVersion: '9.0'",
      'importers:',
      '  "apps/x\\0y":',
      '    dependencies:',
      '      ok:',
      '        specifier: 1.0.0',
      '        version: 1.0.0',
      'packages:',
      '  ok@1.0.0: {}',
      'snapshots:',
      '  ok@1.0.0: {}',
      '',
    ].join('\n');
    const items = cleanItems(parsePnpmLock(lock));
    expect(tuples(items)).toEqual([['npm', 'dependency', 'ok', '1.0.0']]);
    expect(storableAttrs(items)).toBe(true);
    expect(items[0]?.attrs).toMatchObject({ importers: ['apps/xy'], dep_path: 'apps/xy > ok' });
    const workspace = [
      'overrides:',
      '  "par\\0ent>child@1\\0x": 2.0.0',
      'patchedDependencies:',
      '  left-pad@1.3.0: "patches/left\\0pad.patch"',
      '',
    ].join('\n');
    const pins = cleanItems(parsePnpmWorkspace(workspace));
    expect(pins).toHaveLength(2);
    expect(storableAttrs(pins)).toBe(true);
  });
});

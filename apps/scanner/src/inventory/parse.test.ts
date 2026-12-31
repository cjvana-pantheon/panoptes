// Each parser on a small fixture shaped like the real file (acme.example's lockfiles, read from
// origin/staging on 2026-12-10, cut down), and the file names the inventory reads.

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  type ParsedItem,
  cleanItems,
  isRequirementsFile,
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
  parseYarnLock,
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

  it('cuts the peers off a lockfile 5 key and leaves later forms as they were', () => {
    for (const [key, name, version] of [
      ['/react-dom/17.0.2_react@17.0.2', 'react-dom', '17.0.2'],
      ['/@babel/plugin-syntax-jsx/7.18.6_@babel+core@7.20.5', '@babel/plugin-syntax-jsx', '7.18.6'],
      ['/ts-node/11.0.0-beta.1_typescript@5.4.2', 'ts-node', '11.0.0-beta.1'],
      // Many peers are written as one hash.
      ['/webpack-cli/4.10.0_9b8c7d6e5f4a3b2c1d0e', 'webpack-cli', '4.10.0'],
      ['/@babel/core/7.20.5', '@babel/core', '7.20.5'],
      ['/react-dom/18.2.0(react@18.2.0)', 'react-dom', '18.2.0'],
      ['/react-dom@18.2.0(react@18.2.0)', 'react-dom', '18.2.0'],
      ['/@acme/under_score@1.0.0', '@acme/under_score', '1.0.0'],
      ['@babel/core@7.20.5(@types/node@24.1.0)', '@babel/core', '7.20.5'],
    ] as const) {
      expect({ key, split: pnpmKey(key) }).toEqual({ key, split: { name, version } });
    }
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

  it('names the package a lockfile 1 alias installs, not the alias', () => {
    const lock = JSON.stringify({
      name: 'northwind-ledger',
      lockfileVersion: 1,
      dependencies: {
        'lodash-old': { version: 'npm:lodash@4.17.20' },
        'node-types': { version: 'npm:@types/node@24.1.0', dev: true },
        cliui: {
          version: '8.0.1',
          dependencies: { 'string-width-cjs': { version: 'npm:string-width@4.2.3' } },
        },
      },
    });
    const items = parsePackageLock(lock);
    expect(tuples(items)).toEqual([
      ['npm', 'dependency', 'lodash', '4.17.20'],
      ['npm', 'dependency', '@types/node', '24.1.0'],
      ['npm', 'dependency', 'cliui', '8.0.1'],
      ['npm', 'dependency', 'string-width', '4.2.3'],
    ]);
    expect(items.map((item) => item.scope)).toEqual(['prod', 'dev', 'prod', 'prod']);
    // The path keeps the name the tree installs it under.
    expect(items[3]?.attrs?.dep_path).toBe('. > cliui > string-width-cjs');
  });

  it('keeps an alias that names no version, never with an empty one', () => {
    const lock = JSON.stringify({
      lockfileVersion: 1,
      dependencies: {
        one: { version: 'npm:evil-pkg' },
        two: { version: 'npm:evil-two@' },
        three: { version: 'npm:@evil/three@ ' },
      },
    });
    expect(tuples(cleanItems(parsePackageLock(lock)))).toEqual([
      ['npm', 'dependency', 'evil-pkg', '*'],
      ['npm', 'dependency', 'evil-two', '*'],
      ['npm', 'dependency', '@evil/three', '*'],
    ]);
  });

  it('names the package a yarn classic alias installs, not the alias', () => {
    // yarn writes one block for descriptors that resolve to one tarball, the alias often first.
    const lock = [
      '# yarn lockfile v1',
      '',
      '',
      '"lodash-old@npm:lodash@4.17.20":',
      '  version "4.17.20"',
      '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz#aaaa"',
      '',
      '"node-types@npm:@types/node@^24.0.0":',
      '  version "24.1.0"',
      '',
      '"string-width-cjs@npm:string-width@^4.2.0", string-width@^4.1.0:',
      '  name string-width-cjs',
      '  version "4.2.3"',
      '',
      '"left-pad@git+https://example.com/npm:left-pad.git":',
      '  version "1.3.0"',
      '',
    ].join('\n');
    expect(tuples(parseYarnLock(lock))).toEqual([
      ['npm', 'dependency', 'lodash', '4.17.20'],
      ['npm', 'dependency', '@types/node', '24.1.0'],
      ['npm', 'dependency', 'string-width', '4.2.3'],
      ['npm', 'dependency', 'left-pad', '1.3.0'],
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

  /** What the inventory reads from a file at `file`, or undefined when it reads none there. */
  const requirements = (file: string, lines: readonly string[]): string[][] | undefined => {
    const items = parserFor(file)?.(lines.join('\n'));
    return items === undefined
      ? undefined
      : tuples(items).map(([, , name = '', version = '']) => [name, version]);
  };

  it('reads the pins of a requirements folder and of a file named with a prefix', () => {
    const pins = [
      '-r base.txt',
      'django==3.2.0',
      'psycopg[binary]==3.1.0 ; python_version >= "3.9"',
      'celery>=5.3,<6  # any recent one',
      'gunicorn',
    ];
    for (const file of [
      'requirements/base.txt',
      'requirements/local.txt',
      'services/billing/requirements/production.txt',
      'dev-requirements.txt',
      'services/billing/test_requirements.txt',
      'prod.requirements.txt',
    ]) {
      expect({ file, found: requirements(file, pins) }).toEqual({
        file,
        found: [
          ['django', '3.2.0'],
          ['psycopg', '3.1.0'],
          ['celery', '>=5.3,<6'],
          ['gunicorn', '*'],
        ],
      });
    }
    // pip-compile with hashes: one requirement over several lines.
    expect(
      requirements('requirements/production.txt', [
        'django==3.2.0 \\',
        '    --hash=sha256:aaaa \\',
        '    --hash=sha256:bbbb',
        '    # via -r requirements/production.in',
      ])
    ).toEqual([['django', '3.2.0']]);
    // The same with the hashes indented by a tab, in a file of either kind of name.
    for (const file of ['requirements/production.txt', 'requirements.txt']) {
      const found = requirements(file, ['django==3.2.0 \\', '\t--hash=sha256:aaaa']);
      expect({ file, found }).toEqual({ file, found: [['django', '3.2.0']] });
    }
  });

  it('takes a pip option alone as the sign of a requirements file', () => {
    expect(requirements('requirements/local.txt', ['-r base.txt', 'pytest'])).toEqual([
      ['pytest', '*'],
    ]);
    expect(requirements('requirements/local.txt', ['pytest'])).toEqual([]);
  });

  it('reads a specifier in parentheses as the same one without them', () => {
    for (const file of ['requirements/base.txt', 'requirements.txt']) {
      // Alone in the file, so the pin in parentheses is also what shows it to be a pip file.
      expect({ file, found: requirements(file, ['Django (==3.2.0)']) }).toEqual({
        file,
        found: [['Django', '3.2.0']],
      });
      const found = requirements(file, [
        'Flask(===2.0.1)',
        'psycopg[binary] ( == 3.1.0 ) ; python_version >= "3.9"',
        'gunicorn (==20.1.0) --hash=sha256:aaaa',
        'celery (>=5.3,<6)  # any recent one',
      ]);
      expect({ file, found }).toEqual({
        file,
        found: [
          ['Flask', '2.0.1'],
          ['psycopg', '3.1.0'],
          ['gunicorn', '20.1.0'],
          ['celery', '>=5.3,<6'],
        ],
      });
    }
    // A pin is recorded as one, not as a range.
    expect(parserFor('requirements.txt')?.('Django (==3.2.0)')[0]?.attrs).toBeUndefined();
    // Words or a measure in parentheses are still no version.
    expect(
      requirements('requirements/notes.txt', [
        'django==3.2.0',
        'latency (< 200ms)',
        'uptime (high)',
      ])
    ).toEqual([['django', '3.2.0']]);
  });

  it('keeps the pins of a requirements folder beside lines that name no package', () => {
    expect(
      requirements('requirements/base.txt', [
        './libs/shared',
        'libs/shared',
        'wheels/ledger-1.0-py3-none-any.whl',
        'ledger-1.0-py3-none-any.whl',
        'https://example.com/wheels/thing.whl',
        'ledger-sdk @ https://example.com/ledger-sdk.zip',
        '-e .',
        'django==3.2.0',
      ])
    ).toEqual([['django', '3.2.0']]);
  });

  it('makes no package of the prose a requirements folder or file can hold', () => {
    const notes = [
      'Functional requirements',
      '',
      'The ledger must close a month in under 2 days.',
      '- p95 latency < 200ms',
      'latency < 200ms',
      'uptime >= 99.9%',
      'Overview:',
      'Throughput.',
    ];
    for (const file of ['requirements/notes.txt', 'docs/system-requirements.txt']) {
      expect({ file, found: requirements(file, notes) }).toEqual({ file, found: [] });
      // Bare words alone could be packages or a list of topics: with no version and no pip
      // option in the file, they are taken for the second.
      expect({ file, found: requirements(file, ['latency', 'throughput']) }).toEqual({
        file,
        found: [],
      });
      // A note on what a system needs is written like version ranges, so ranges alone are no sign
      // of a pip file. No advisory matches a range, so a pip file of ranges only loses no match.
      expect({
        file,
        found: requirements(file, [
          'System requirements',
          'Python >= 3.8',
          'Node.js >= 18',
          'Docker',
          'PostgreSQL >= 14, < 19',
          'Linux',
          'RAM >= 8',
        ]),
      }).toEqual({ file, found: [] });
    }
  });

  it('reads a requirements folder file built to be slow in time that grows with the file', () => {
    const long = 200_000;
    const lines = [
      `a${' '.repeat(long)}!`,
      `a==1${'.1'.repeat(long)}!`,
      `a==1.0a${'-a'.repeat(long)}!`,
      `a${'-'.repeat(long)}`,
      `a==1${',>1'.repeat(long)}!`,
      `a[${'x,'.repeat(long)}`,
      'django==3.2.0',
    ];
    const started = performance.now();
    expect(requirements('requirements/base.txt', lines)).toEqual([['django', '3.2.0']]);
    expect(performance.now() - started).toBeLessThan(2_000);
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
    // The rule for requirements files, for callers that need the name and not the parser.
    for (const file of [
      'requirements.txt',
      'tools/requirements-dev.lock',
      'requirements/base.txt',
      'dev-requirements.txt',
    ]) {
      expect({ file, named: isRequirementsFile(file) }).toEqual({ file, named: true });
    }
    for (const file of ['requirements.in', 'requirements/base.in', 'docs/base.txt']) {
      expect({ file, named: isRequirementsFile(file) }).toEqual({ file, named: false });
    }
    for (const file of [
      'node_modules/x/package.json',
      'README.md',
      'apps/assistant-worker/Dockerfile.dockerignore',
      'containers/k6/Containerfile.dockerignore',
      'docs/Containerfiles.md',
      'docs/.github/workflows/x.yml',
      'requirements.in',
      'requirements/base.in',
      'requirements/README.md',
      'requirements/archive/old.txt',
      'business_requirements/base.txt',
      'myrequirements.txt',
      'node_modules/x/requirements/base.txt',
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

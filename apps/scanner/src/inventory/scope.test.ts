// Dependency scope per lockfile: which resolved packages ship (prod), which are reached only
// through development dependencies (dev), and which the lockfile cannot tell (unknown). The pnpm
// fixtures follow the shape of acme.example's lockfile (two YAML documents: the package manager's
// own, then the workspace; peer-suffixed snapshot keys; workspace links), read 2026-12-10.

import { describe, expect, it } from 'vitest';
import {
  type ParsedItem,
  parsePackageLock,
  parsePnpmLock,
  parsePoetryLock,
  parseUvLock,
  parseYarnLock,
} from './parse.js';

/** name@version -> [scope, direct, importers, dependency path] for each dependency item. */
function scopes(items: readonly ParsedItem[]): Record<string, unknown[]> {
  return Object.fromEntries(
    items
      .filter((item) => item.kind === 'dependency')
      .map((item) => [
        `${item.package}@${item.version}`,
        [item.scope, item.attrs?.direct, item.attrs?.importers, item.attrs?.dep_path],
      ])
  );
}

const PNPM_TWO_DOCUMENTS = `---
lockfileVersion: '9.0'

importers:

  .:
    configDependencies: {}
    packageManagerDependencies:
      pnpm:
        specifier: 12.26.0
        version: 12.26.0

packages:

  pnpm@12.26.0:
    resolution: {integrity: sha512-AAAA}

snapshots:

  pnpm@12.26.0: {}

---
lockfileVersion: '9.0'

importers:

  .:
    devDependencies:
      vitest:
        specifier: ^3.2.7
        version: 3.2.7(@types/node@24.1.0)
      '@acme/config':
        specifier: workspace:*
        version: link:packages/config

  apps/hub:
    dependencies:
      react:
        specifier: ^19.3.1
        version: 19.3.1
      zod:
        specifier: ^4.6.7
        version: 4.6.7
    devDependencies:
      undici:
        specifier: ^7.0.0
        version: 7.10.0

  apps/worker:
    dependencies:
      undici:
        specifier: ^6.0.0
        version: 6.21.0

  tools/canary:
    devDependencies:
      zod:
        specifier: ^4.6.7
        version: 4.6.7

packages:

  vitest@3.2.7:
    resolution: {integrity: sha512-BBBB}

  tinypool@2.1.2:
    resolution: {integrity: sha512-CCCC}

  '@types/node@24.1.0':
    resolution: {integrity: sha512-DDDD}

  react@19.3.1:
    resolution: {integrity: sha512-EEEE}

  scheduler@0.27.0:
    resolution: {integrity: sha512-FFFF}

  zod@4.6.7:
    resolution: {integrity: sha512-GGGG}

  undici@7.10.0:
    resolution: {integrity: sha512-HHHH}

  undici@6.21.0:
    resolution: {integrity: sha512-IIII}

  string-width@4.2.3:
    resolution: {integrity: sha512-JJJJ}

  orphan@1.0.0:
    resolution: {integrity: sha512-KKKK}

snapshots:

  vitest@3.2.7(@types/node@24.1.0):
    dependencies:
      tinypool: 2.1.2
      '@types/node': 24.1.0
      string-width-cjs: string-width@4.2.3

  tinypool@2.1.2: {}

  '@types/node@24.1.0': {}

  react@19.3.1:
    optionalDependencies:
      scheduler: 0.27.0

  scheduler@0.27.0: {}

  zod@4.6.7: {}

  undici@7.10.0: {}

  undici@6.21.0: {}

  string-width@4.2.3: {}

  orphan@1.0.0: {}
`;

describe('pnpm scope', () => {
  const found = scopes(parsePnpmLock(PNPM_TWO_DOCUMENTS));

  it('follows dependencies and optionalDependencies of each importer through snapshots', () => {
    expect(found['react@19.3.1']).toEqual(['prod', true, ['apps/hub'], 'apps/hub > react']);
    expect(found['scheduler@0.27.0']).toEqual([
      'prod',
      false,
      ['apps/hub'],
      'apps/hub > react > scheduler',
    ]);
  });

  it('calls a package prod when any importer ships it, dev under another', () => {
    // zod is a dependency of apps/hub and a devDependency of tools/canary.
    expect(found['zod@4.6.7']?.[0]).toBe('prod');
    expect(found['zod@4.6.7']?.[2]).toEqual(['apps/hub']);
  });

  it('decides each version on its own', () => {
    expect(found['undici@6.21.0']).toEqual(['prod', true, ['apps/worker'], 'apps/worker > undici']);
    expect(found['undici@7.10.0']).toEqual(['dev', true, [], 'apps/hub > undici']);
  });

  it('reaches peer-suffixed snapshots and aliases through devDependencies only', () => {
    expect(found['vitest@3.2.7']).toEqual(['dev', true, [], '. > vitest']);
    expect(found['tinypool@2.1.2']).toEqual(['dev', false, [], '. > vitest > tinypool']);
    expect(found['string-width@4.2.3']).toEqual([
      'dev',
      false,
      [],
      '. > vitest > string-width-cjs',
    ]);
  });

  it("treats the package manager's own document as development tooling", () => {
    expect(found['pnpm@12.26.0']).toEqual(['dev', true, [], '. > pnpm']);
  });

  it('calls a package no importer reaches unknown', () => {
    expect(found['orphan@1.0.0']?.[0]).toBe('unknown');
  });
});

describe('pnpm scope of a lockfile with no importers', () => {
  // A repository of one package: lockfiles 5 and 6 name its dependencies at the root.
  it('reads the root groups of a lockfile 6', () => {
    const found = scopes(
      parsePnpmLock(`lockfileVersion: '6.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

dependencies:
  lodash-old:
    specifier: npm:lodash@4.17.20
    version: /lodash@4.17.20
  react-dom:
    specifier: ^18.2.0
    version: 18.2.0(react@18.2.0)

optionalDependencies:
  fsevents:
    specifier: ^2.3.3
    version: 2.3.3

devDependencies:
  vitest:
    specifier: ^0.34.6
    version: 0.34.6

packages:

  /fsevents@2.3.3:
    resolution: {integrity: sha512-AAAA}
    optional: true

  /lodash@4.17.20:
    resolution: {integrity: sha512-BBBB}
    dev: false

  /react-dom@18.2.0(react@18.2.0):
    resolution: {integrity: sha512-CCCC}
    peerDependencies:
      react: ^18.2.0
    dependencies:
      scheduler: 0.23.0
    dev: false

  /scheduler@0.23.0:
    resolution: {integrity: sha512-DDDD}
    dev: false

  /tinypool@0.7.0:
    resolution: {integrity: sha512-EEEE}
    dev: true

  /vitest@0.34.6:
    resolution: {integrity: sha512-FFFF}
    dependencies:
      tinypool: 0.7.0
    dev: true
`)
    );
    expect(found['react-dom@18.2.0']).toEqual(['prod', true, ['.'], '. > react-dom']);
    expect(found['scheduler@0.23.0']).toEqual(['prod', false, ['.'], '. > react-dom > scheduler']);
    expect(found['lodash@4.17.20']).toEqual(['prod', true, ['.'], '. > lodash-old']);
    expect(found['fsevents@2.3.3']?.[0]).toBe('prod');
    expect(found['vitest@0.34.6']).toEqual(['dev', true, [], '. > vitest']);
    expect(found['tinypool@0.7.0']).toEqual(['dev', false, [], '. > vitest > tinypool']);
  });

  it('reads the root groups of a lockfile 5, peers in its keys and versions', () => {
    const found = scopes(
      parsePnpmLock(`lockfileVersion: 5.4

specifiers:
  '@babel/plugin-syntax-jsx': ^7.18.6
  react: ^17.0.2
  react-dom: ^17.0.2

dependencies:
  react: 17.0.2
  react-dom: 17.0.2_react@17.0.2

devDependencies:
  '@babel/plugin-syntax-jsx': 7.18.6_@babel+core@7.20.5

packages:

  /@babel/core/7.20.5:
    resolution: {integrity: sha512-AAAA}
    dev: true

  /@babel/plugin-syntax-jsx/7.18.6_@babel+core@7.20.5:
    resolution: {integrity: sha512-BBBB}
    peerDependencies:
      '@babel/core': ^7.0.0-0
    dependencies:
      '@babel/core': 7.20.5
    dev: true

  /react-dom/17.0.2_react@17.0.2:
    resolution: {integrity: sha512-CCCC}
    peerDependencies:
      react: 17.0.2
    dependencies:
      react: 17.0.2
      scheduler: 0.20.2
    dev: false

  /react/17.0.2:
    resolution: {integrity: sha512-DDDD}
    dev: false

  /scheduler/0.20.2:
    resolution: {integrity: sha512-EEEE}
    dev: false
`)
    );
    expect(found).toEqual({
      '@babel/core@7.20.5': ['dev', false, [], '. > @babel/plugin-syntax-jsx > @babel/core'],
      '@babel/plugin-syntax-jsx@7.18.6': ['dev', true, [], '. > @babel/plugin-syntax-jsx'],
      'react-dom@17.0.2': ['prod', true, ['.'], '. > react-dom'],
      'react@17.0.2': ['prod', true, ['.'], '. > react'],
      'scheduler@0.20.2': ['prod', false, ['.'], '. > react-dom > scheduler'],
    });
  });

  it('calls a package prod when any of its peer variants is', () => {
    const items = parsePnpmLock(`lockfileVersion: 5.4

dependencies:
  ledger-form: 1.0.0_react@17.0.2

devDependencies:
  storybook: 6.5.0

packages:

  /ledger-form/1.0.0_react@16.14.0:
    resolution: {integrity: sha512-AAAA}
    dev: true

  /ledger-form/1.0.0_react@17.0.2:
    resolution: {integrity: sha512-AAAA}

  /storybook/6.5.0:
    resolution: {integrity: sha512-BBBB}
    dependencies:
      ledger-form: 1.0.0_react@16.14.0
    dev: true
`);
    expect(items.map((item) => [item.package, item.scope])).toEqual([
      ['ledger-form', 'prod'],
      ['ledger-form', 'prod'],
      ['storybook', 'dev'],
    ]);
  });
});

describe('package-lock.json scope', () => {
  const lock = JSON.stringify({
    name: 'fixture',
    lockfileVersion: 3,
    packages: {
      '': {
        name: 'fixture',
        dependencies: { 'left-pad': '^1.3.0' },
        devDependencies: { '@types/node': '^24.0.0' },
      },
      'node_modules/left-pad': { version: '1.3.0' },
      'node_modules/@types/node': { version: '24.1.0', dev: true },
      'node_modules/fsevents': { version: '2.3.3', devOptional: true, optional: true },
      'node_modules/a/node_modules/left-pad': { version: '1.1.0' },
    },
  });

  it('reads dev as dev, devOptional (an optional dependency of a prod package) as prod', () => {
    const found = scopes(parsePackageLock(lock));
    expect(found['left-pad@1.3.0']).toEqual(['prod', true, ['.'], '. > left-pad']);
    expect(found['@types/node@24.1.0']).toEqual(['dev', true, [], '. > @types/node']);
    expect(found['fsevents@2.3.3']?.[0]).toBe('prod');
    expect(found['left-pad@1.1.0']).toEqual(['prod', false, ['.'], '. > a > left-pad']);
  });
});

const YARN_MANIFEST = JSON.stringify({
  name: 'companion-module',
  dependencies: { '@companion-module/base': '2.2.2' },
  devDependencies: { prettier: '3.10.2', '@companion-module/tools': 'patch:tools-patch' },
});

const YARN_BERRY = `# This file is generated by running "yarn install" inside your project.
# Manual changes might be lost - proceed with caution!

__metadata:
  version: 10
  cacheKey: 10c0

"@companion-module/base@npm:2.2.2":
  version: 2.2.2
  resolution: "@companion-module/base@npm:2.2.2"
  dependencies:
    colord: "npm:^2.10.0"
  checksum: 10c0/aaaa
  languageName: node
  linkType: hard

"@companion-module/tools@npm:3.0.2":
  version: 3.0.2
  resolution: "@companion-module/tools@npm:3.0.2"
  dependencies:
    tar: "npm:^7.5.16"
  languageName: node
  linkType: hard

"@companion-module/tools@patch:tools-patch":
  version: 3.0.2
  resolution: "@companion-module/tools@patch:@companion-module/tools@npm%3A3.0.2#~/.yarn/patches/tools.patch::version=3.0.2&hash=x"
  dependencies:
    tar: "npm:^7.5.16"
  languageName: node
  linkType: hard

"colord@npm:^2.10.0":
  version: 2.11.0
  resolution: "colord@npm:2.11.0"
  languageName: node
  linkType: hard

"prettier@npm:3.10.2":
  version: 3.10.2
  resolution: "prettier@npm:3.10.2"
  languageName: node
  linkType: hard

"tar@npm:8.0.4, tar@npm:^7.5.16":
  version: 8.0.4
  resolution: "tar@npm:8.0.4"
  languageName: node
  linkType: hard

"companion-module@workspace:.":
  version: 0.0.0-use.local
  resolution: "companion-module@workspace:."
  dependencies:
    "@companion-module/base": "npm:2.2.2"
    prettier: "npm:3.10.2"
  languageName: unknown
  linkType: soft
`;

const YARN_CLASSIC = `# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"@companion-module/base@2.2.2":
  version "2.2.2"
  resolved "https://registry.yarnpkg.com/@companion-module/base/-/base-2.2.2.tgz#abc"
  integrity sha512-AAAA
  dependencies:
    colord "^2.10.0"

colord@^2.10.0:
  version "2.11.0"
  resolved "https://registry.yarnpkg.com/colord/-/colord-2.11.0.tgz#def"

prettier@3.10.2, prettier@^3.0.0:
  version "3.10.2"
  resolved "https://registry.yarnpkg.com/prettier/-/prettier-3.10.2.tgz#ghi"
`;

describe('yarn.lock', () => {
  it('reads a berry lockfile, its patched packages once, and scope from the manifest beside it', () => {
    const items = parseYarnLock(YARN_BERRY, { manifest: YARN_MANIFEST });
    expect(items.map((item) => `${item.package}@${item.version}`).sort()).toEqual([
      '@companion-module/base@2.2.2',
      '@companion-module/tools@3.0.2',
      'colord@2.11.0',
      'prettier@3.10.2',
      'tar@8.0.4',
    ]);
    const found = scopes(items);
    expect(found['@companion-module/base@2.2.2']).toEqual([
      'prod',
      true,
      ['.'],
      '. > @companion-module/base',
    ]);
    expect(found['colord@2.11.0']).toEqual([
      'prod',
      false,
      ['.'],
      '. > @companion-module/base > colord',
    ]);
    expect(found['prettier@3.10.2']?.[0]).toBe('dev');
    expect(found['tar@8.0.4']).toEqual(['dev', false, [], '. > @companion-module/tools > tar']);
  });

  it('reads a classic lockfile, with scope from the manifest', () => {
    const found = scopes(parseYarnLock(YARN_CLASSIC, { manifest: YARN_MANIFEST }));
    expect(Object.keys(found).sort()).toEqual([
      '@companion-module/base@2.2.2',
      'colord@2.11.0',
      'prettier@3.10.2',
    ]);
    expect(found['colord@2.11.0']?.[0]).toBe('prod');
    expect(found['prettier@3.10.2']?.[0]).toBe('dev');
  });

  it('follows a classic alias from the manifest to the package it installs', () => {
    const lock = `# yarn lockfile v1


"lodash-old@npm:lodash@4.17.20":
  version "4.17.20"

wrap@^1.0.0:
  version "1.0.0"
  dependencies:
    string-width-cjs "npm:string-width@^4.2.0"

"string-width-cjs@npm:string-width@^4.2.0":
  version "4.2.3"
`;
    const manifest = JSON.stringify({
      dependencies: { 'lodash-old': 'npm:lodash@4.17.20' },
      devDependencies: { wrap: '^1.0.0' },
    });
    expect(scopes(parseYarnLock(lock, { manifest }))).toEqual({
      'lodash@4.17.20': ['prod', true, ['.'], '. > lodash-old'],
      'wrap@1.0.0': ['dev', true, [], '. > wrap'],
      'string-width@4.2.3': ['dev', false, [], '. > wrap > string-width-cjs'],
    });
  });

  it('calls every package unknown when there is no manifest beside it', () => {
    const items = parseYarnLock(YARN_CLASSIC);
    expect(items.map((item) => item.scope)).toEqual(['unknown', 'unknown', 'unknown']);
  });
});

// acme.example staging's tools/audio-ml/uv.lock, whole: a project with no dependencies.
const UV_REAL = `version = 1
revision = 5
requires-python = ">=3.12"

[[package]]
name = "acme-audio-ml"
version = "1.0.0"
source = { editable = "." }
`;

// The same project with dependencies, as uv writes them (crates/uv-lock serialize.rs: an edge is
// { name, version and source only when the name has more than one, extra, marker }).
const UV_WITH_DEPENDENCIES = `version = 1
revision = 5
requires-python = ">=3.12"

[[package]]
name = "acme-audio-ml"
version = "1.0.0"
source = { editable = "." }
dependencies = [
    { name = "numpy" },
]

[package.optional-dependencies]
plot = [
    { name = "matplotlib" },
]

[package.dev-dependencies]
dev = [
    { name = "pytest" },
]

[[package]]
name = "numpy"
version = "2.5.5"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "matplotlib"
version = "3.10.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "9.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "pluggy" },
]

[[package]]
name = "pluggy"
version = "1.6.0"
source = { registry = "https://pypi.org/simple" }
`;

describe('uv.lock', () => {
  it('reads the real file as parsed with no third-party package', () => {
    expect(parseUvLock(UV_REAL)).toEqual([]);
  });

  it('follows dependencies and optional groups as prod, dev groups as dev', () => {
    const found = scopes(parseUvLock(UV_WITH_DEPENDENCIES));
    expect(found['numpy@2.5.5']).toEqual(['prod', true, ['.'], '. > numpy']);
    expect(found['matplotlib@3.10.0']?.[0]).toBe('prod');
    expect(found['pytest@9.0.0']).toEqual(['dev', true, [], '. > pytest']);
    expect(found['pluggy@1.6.0']).toEqual(['dev', false, [], '. > pytest > pluggy']);
  });
});

describe('poetry.lock', () => {
  it('reads scope from groups or category', () => {
    const lock = `[[package]]
name = "requests"
version = "2.32.3"
groups = ["main"]

[[package]]
name = "pytest"
version = "9.0.0"
groups = ["dev"]

[[package]]
name = "black"
version = "24.1.0"
category = "dev"

[[package]]
name = "idna"
version = "3.10"
`;
    const found = scopes(parsePoetryLock(lock));
    expect(found['requests@2.32.3']?.[0]).toBe('prod');
    expect(found['pytest@9.0.0']?.[0]).toBe('dev');
    expect(found['black@24.1.0']?.[0]).toBe('dev');
    expect(found['idna@3.10']?.[0]).toBe('unknown');
  });
});

describe('the scope walk and a lockfile built to be slow', () => {
  /** A pnpm lockfile whose packages form one chain, the last reached by every importer. */
  function chain(length: number, importers: number): string {
    const lines = ["lockfileVersion: '9.0'", 'importers:'];
    const last = length - 1;
    for (let i = 0; i < importers; i += 1) {
      lines.push(
        `  apps/app-${String(i)}:`,
        '    dependencies:',
        `      pkg-${String(last)}:`,
        `        specifier: ^1.0.0`,
        `        version: 1.0.${String(last)}`
      );
    }
    lines.push('packages:');
    for (let n = 0; n < length; n += 1) lines.push(`  pkg-${String(n)}@1.0.${String(n)}: {}`);
    lines.push('snapshots:');
    for (let n = 0; n < length; n += 1) {
      lines.push(`  pkg-${String(n)}@1.0.${String(n)}:`);
      if (n > 0)
        lines.push('    dependencies:', `      pkg-${String(n - 1)}: 1.0.${String(n - 1)}`);
      else lines.push('    resolution: {}');
    }
    return `${lines.join('\n')}\n`;
  }

  it('walks a long chain under many importers in time that grows with the file, not its square', () => {
    // 200 importers over a chain of 5,000 held the event loop for 28.7 seconds and half a
    // gigabyte when each step copied its trail. The file is under one megabyte.
    const text = chain(5_000, 200);
    expect(text.length).toBeLessThan(1024 * 1024);
    const started = performance.now();
    const found = scopes(parsePnpmLock(text));
    const elapsed = performance.now() - started;
    expect(Object.keys(found)).toHaveLength(5_000);
    expect(found['pkg-4999@1.0.4999']).toEqual([
      'prod',
      true,
      // The first twenty importers that reach it, in name order.
      Array.from({ length: 20 }, (_, i) => `apps/app-${String(i)}`).sort(),
      'apps/app-0 > pkg-4999',
    ]);
    // The far end of the chain: reached, and its path cut to what an item keeps.
    const far = found['pkg-0@1.0.0'];
    expect(far?.[0]).toBe('prod');
    expect(far?.[1]).toBe(false);
    expect(String(far?.[3])).toHaveLength(300);
    expect(String(far?.[3]).startsWith('apps/app-0 > pkg-4999 > pkg-4998 > ')).toBe(true);
    expect(elapsed).toBeLessThan(5_000);
  });

  it('reads a uv lockfile of one name in many versions without comparing each with all', () => {
    const count = 40_000;
    const lines = [
      'version = 1',
      '[[package]]',
      'name = "app"',
      'version = "0.1.0"',
      'source = { virtual = "." }',
      `dependencies = [{ name = "dup", version = "1.0.${String(count - 1)}" }]`,
    ];
    for (let n = 0; n < count; n += 1) {
      lines.push(
        '[[package]]',
        'name = "dup"',
        `version = "1.0.${String(n)}"`,
        'source = { registry = "https://pypi.org/simple" }'
      );
      if (n > 0) lines.push(`dependencies = [{ name = "dup", version = "1.0.${String(n - 1)}" }]`);
    }
    const started = performance.now();
    const found = scopes(parseUvLock(`${lines.join('\n')}\n`));
    const elapsed = performance.now() - started;
    expect(Object.keys(found)).toHaveLength(count);
    expect(found['dup@1.0.0']?.[0]).toBe('prod');
    expect(found[`dup@1.0.${String(count - 1)}`]).toEqual(['prod', true, ['.'], '. > dup']);
    // Five seconds when every version was compared with every other; a third of one now.
    expect(elapsed).toBeLessThan(2_500);
  });

  it('refuses a uv lockfile whose extras multiply at every level', () => {
    // Each package asks the next for an extra that names the next twice: the edges of the first
    // package double at every level, sixty levels deep.
    const lines = [
      'version = 1',
      '[[package]]',
      'name = "app"',
      'version = "0.1.0"',
      'source = { virtual = "." }',
      'dependencies = [{ name = "p0", extra = ["x"] }]',
    ];
    for (let n = 0; n < 60; n += 1) {
      const next = `{ name = "p${String(n + 1)}", extra = ["x"] }`;
      lines.push(
        '[[package]]',
        `name = "p${String(n)}"`,
        'version = "1.0.0"',
        'source = { registry = "https://pypi.org/simple" }',
        `[package.optional-dependencies]`,
        `x = [${next}, ${next}]`
      );
    }
    lines.push('[[package]]', 'name = "p60"', 'version = "1.0.0"', 'source = { registry = "r" }');
    const started = performance.now();
    expect(() => parseUvLock(`${lines.join('\n')}\n`)).toThrow(
      'the dependency graph is larger than the scanner walks'
    );
    expect(performance.now() - started).toBeLessThan(10_000);
  });

  it('refuses a graph that would take more steps than it walks', () => {
    // 3,000 importers over a chain of 2,000 is six million steps.
    expect(() => parsePnpmLock(chain(2_000, 3_000))).toThrow(
      'the dependency graph is larger than the scanner walks'
    );
  });
});

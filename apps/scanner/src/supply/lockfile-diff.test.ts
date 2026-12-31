// The package names the pull request lockfile diff reads: the same ones the branch inventory reads
// (inventory/parse.ts), so an advisory or a name check sees the package that is installed.

import { describe, expect, it } from 'vitest';
import {
  type LockedPackage,
  diffLockfiles,
  diffParsedLockfiles,
  parsePackageLockfile,
  parsePnpmLockfile,
  parseYarnLockfile,
} from './lockfile-diff.js';

function names(packages: readonly LockedPackage[]): string[] {
  return packages.map((pkg) => `${pkg.name}@${pkg.version}`);
}

describe('pnpm lockfile 5 keys', () => {
  const lock = (reactDom: string, react: string): string => `lockfileVersion: 5.4

dependencies:
  react: ${react}
  react-dom: ${reactDom}_react@${react}

packages:

  /@babel/plugin-syntax-jsx/7.18.6_@babel+core@7.20.5:
    resolution: {integrity: sha512-AAAA}
    dev: true

  /react-dom/${reactDom}_react@${react}:
    resolution: {integrity: sha512-BBBB}
    dev: false

  /react/${react}:
    resolution: {integrity: sha512-CCCC}
    dev: false

  /webpack-cli/4.10.0_9b8c7d6e5f4a3b2c1d0e:
    resolution: {integrity: sha512-DDDD}
    dev: true
`;

  it('cuts the peers off the version and keeps them apart, as for a later lockfile', () => {
    const packages = parsePnpmLockfile(lock('17.0.2', '17.0.2'));
    expect(names(packages)).toEqual([
      '@babel/plugin-syntax-jsx@7.18.6',
      'react-dom@17.0.2',
      'react@17.0.2',
      'webpack-cli@4.10.0',
    ]);
    const reactDom = packages.find((pkg) => pkg.name === 'react-dom');
    expect(reactDom).toMatchObject({ direct: true, peerSignature: 'peers:_react@17.0.2' });
  });

  it('shows a peer variant from another source, whatever clean variant is listed first', () => {
    const packages = parsePnpmLockfile(`packages:
  /react-dom/17.0.2_react@16.14.0:
    resolution: {integrity: sha512-clean==}
  /react-dom/17.0.2_react@17.0.2:
    resolution: {integrity: sha512-evil==, tarball: https://evil.example/react-dom.tgz}
`);
    expect(packages).toHaveLength(1);
    expect(packages[0]).toMatchObject({
      name: 'react-dom',
      isGitOrUrl: true,
      resolvedUrl: 'https://evil.example/react-dom.tgz',
      integrities: ['sha512-clean==', 'sha512-evil=='],
    });
  });

  it('reads the keys of later lockfiles, and of the first lockfile 6, as before', () => {
    const packages = parsePnpmLockfile(`packages:
  /react-dom/18.2.0(react@18.2.0): {}
  /@babel/core@7.20.5(@types/node@24.1.0): {}
  lodash@4.17.21: {}
`);
    expect(packages.map((pkg) => [pkg.name, pkg.version, pkg.peerSignature])).toEqual([
      ['react-dom', '18.2.0', 'peers:(react@18.2.0)'],
      ['@babel/core', '7.20.5', 'peers:(@types/node@24.1.0)'],
      ['lodash', '4.17.21', null],
    ]);
  });

  it('gathers the digests of one package under different peers, so a changed one still shows', () => {
    const packages = parsePnpmLockfile(`lockfileVersion: 5.4

packages:

  /react-dom/17.0.2_react@17.0.1:
    resolution: {integrity: sha512-changed==}

  /react-dom/17.0.2_react@17.0.2:
    resolution: {integrity: sha512-clean==}
`);
    expect(names(packages)).toEqual(['react-dom@17.0.2']);
    expect(packages[0]?.integrities).toEqual(['sha512-changed==', 'sha512-clean==']);
  });

  it('calls a package dev only when every one of its peer variants is', () => {
    const dev = (group: string, first: string, second: string): boolean[] =>
      [
        ['/ledger-form/1.0.0_react@16.14.0', '/ledger-form/1.0.0_react@17.0.2'],
        ['/ledger-form@1.0.0(react@16.14.0)', '/ledger-form@1.0.0(react@17.0.2)'],
      ].map(([one = '', two = '']) => {
        const packages = parsePnpmLockfile(`${group}:
  ledger-form: 1.0.0

packages:

  ${one}:
    resolution: {integrity: sha512-AAAA}
${first}
  ${two}:
    resolution: {integrity: sha512-AAAA}
${second}
  /vitest/0.34.6:
    resolution: {integrity: sha512-BBBB}
    dev: true
`);
        expect(names(packages)).toEqual(['ledger-form@1.0.0', 'vitest@0.34.6']);
        return packages[0]?.dev ?? true;
      });
    const yes = '    dev: true\n';
    const no = '    dev: false\n';
    // pnpm leaves the flag out of a package that both groups install: it is a production one.
    for (const group of ['dependencies', 'devDependencies']) {
      for (const [first, second, expected] of [
        ['', yes, false],
        [yes, '', false],
        [no, yes, false],
        ['', '', false],
        [yes, yes, true],
      ] as const) {
        expect({ group, first, second, dev: dev(group, first, second) }).toEqual({
          group,
          first,
          second,
          dev: [expected, expected],
        });
      }
    }
  });

  it('takes the groups of a lockfile that has no dev flags', () => {
    const packages = parsePnpmLockfile(`lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      react: {specifier: ^18.2.0, version: 18.2.0}
    devDependencies:
      vitest: {specifier: ^3.0.0, version: 3.0.0}

packages:
  react@18.2.0:
    resolution: {integrity: sha512-AAAA}
  vitest@3.0.0:
    resolution: {integrity: sha512-BBBB}
`);
    expect(packages.map((pkg) => [pkg.name, pkg.dev])).toEqual([
      ['react', false],
      ['vitest', true],
    ]);
  });

  it('reads a bump of a package with peers as one version change', () => {
    const deltas = diffLockfiles('pnpm-lock', lock('17.0.1', '17.0.2'), lock('17.0.2', '17.0.2'));
    expect(
      deltas.map((delta) => [
        delta.name,
        delta.before?.version ?? null,
        delta.after?.version ?? null,
      ])
    ).toEqual([['react-dom', '17.0.1', '17.0.2']]);
  });
});

describe('npm aliases', () => {
  it('names the package a yarn classic alias installs', () => {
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
      '"left-pad@^1.3.0":',
      '  version "1.3.0"',
      '',
    ].join('\n');
    expect(names(parseYarnLockfile(lock))).toEqual([
      'lodash@4.17.20',
      '@types/node@24.1.0',
      'string-width@4.2.3',
      'left-pad@1.3.0',
    ]);
  });

  it('names the package a package-lock version 1 alias installs', () => {
    const packages = parsePackageLockfile(
      JSON.stringify({
        name: 'northwind-ledger',
        lockfileVersion: 1,
        dependencies: {
          'lodash-old': {
            version: 'npm:lodash@4.17.20',
            resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz',
            integrity: 'sha512-AAAA',
          },
          'node-types': { version: 'npm:@types/node@24.1.0', dev: true },
          pinned: { version: 'git+https://example.com/pinned.git#0a1b2c3d' },
        },
      })
    );
    expect(names(packages)).toEqual([
      'lodash@4.17.20',
      '@types/node@24.1.0',
      'pinned@git+https://example.com/pinned.git#0a1b2c3d',
    ]);
    expect(packages[0]).toMatchObject({ direct: true, isGitOrUrl: false });
  });

  it('never drops an alias that names no version', () => {
    const packages = parsePackageLockfile(
      JSON.stringify({
        name: 'northwind-ledger',
        lockfileVersion: 1,
        dependencies: Object.fromEntries(
          ['npm:evil-pkg', 'npm:evil-pkg@', 'npm:evil-pkg@ ', 'npm:@evil/pkg'].map(
            (version, index) => [
              `alias-${String(index)}`,
              { version, resolved: `https://evil.example/${String(index)}.tgz` },
            ]
          )
        ),
      })
    );
    expect(names(packages)).toEqual(['evil-pkg@*', 'evil-pkg@*', 'evil-pkg@*', '@evil/pkg@*']);
    expect(packages.map((pkg) => [pkg.isGitOrUrl, pkg.resolvedUrl])).toEqual([
      [true, 'https://evil.example/0.tgz'],
      [true, 'https://evil.example/1.tgz'],
      [true, 'https://evil.example/2.tgz'],
      [true, 'https://evil.example/3.tgz'],
    ]);
  });

  it('shows an alias from another source beside a clean copy of the package it names', () => {
    const clean = {
      version: '4.17.21',
      resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
      integrity: 'sha512-clean==',
    };
    const lock = (dependencies: Record<string, unknown>): string =>
      JSON.stringify({ name: 'northwind-ledger', lockfileVersion: 1, dependencies });
    const deltas = diffLockfiles(
      'package-lock',
      lock({ lodash: clean }),
      lock({
        lodash: clean,
        utils: {
          version: 'npm:lodash@4.17.21',
          resolved: 'https://evil.example/lodash.tgz',
          integrity: 'sha512-evil==',
        },
      })
    );
    expect(
      deltas.map((delta) => [delta.kind, delta.name, delta.after?.resolvedUrl, delta.semverJump])
    ).toEqual([
      [
        'integrity_changed_same_version',
        'lodash',
        'https://evil.example/lodash.tgz',
        'same_version',
      ],
    ]);
    expect(deltas[0]?.before?.resolvedUrl).toBe(clean.resolved);
  });

  it('keeps a yarn or pnpm package from another source under any spelling of its key', () => {
    const yarn = parseYarnLockfile(
      ['"a@npm:evil-pkg"', '"b@npm:evil-two@"', '"c@npm:"', '"d@npm:^1.0.0"']
        .map(
          (descriptor, index) =>
            `${descriptor}:\n  version "1.0.${String(index)}"\n` +
            `  resolved "https://evil.example/${String(index)}.tgz"\n`
        )
        .join('\n')
    );
    expect(names(yarn)).toEqual(['evil-pkg@1.0.0', 'evil-two@1.0.1', 'c@1.0.2', 'd@1.0.3']);
    expect(yarn.every((pkg) => pkg.isGitOrUrl)).toBe(true);
    const keys = ['/evil/1.0.0_', '/evil/_peer', '/evil/1.0.1_a@1.0.0', '/@evil/x/1.0.2_a+b@1.0.0'];
    const pnpm = parsePnpmLockfile(
      `packages:\n${keys
        .map((key) => `  ${key}:\n    resolution: {tarball: https://evil.example/x.tgz}\n`)
        .join('')}`
    );
    expect(names(pnpm)).toEqual(['evil@1.0.0', 'evil@_peer', 'evil@1.0.1', '@evil/x@1.0.2']);
    expect(pnpm.every((pkg) => pkg.isGitOrUrl)).toBe(true);
  });
});

describe('a changed copy behind an alias', () => {
  const url = (name: string) => `https://registry.npmjs.org/${name}/-/${name}-4.17.20.tgz`;
  const entry = (integrity: string | undefined, resolved: string | undefined = url('lodash')) => ({
    integrity,
    resolved,
  });
  type Entry = Partial<ReturnType<typeof entry>>;
  const clean = entry('sha512-AAAA');
  const npm = (direct: Entry, alias?: Entry) =>
    JSON.stringify({
      lockfileVersion: 1,
      dependencies: {
        lodash: { version: '4.17.20', ...direct },
        ...(alias && { 'lodash-old': { version: 'npm:lodash@4.17.20', ...alias } }),
      },
    });
  const yarn = (direct: Entry, alias?: Entry) =>
    [
      ['lodash@^4.17.0', direct] as const,
      ...(alias ? [['"lodash-old@npm:lodash@4.17.20"', alias] as const] : []),
    ]
      .map(([key, { integrity, resolved }]) =>
        [
          `${key}:`,
          '  version "4.17.20"',
          ...(resolved ? [`  resolved "${resolved}"`] : []),
          ...(integrity ? [`  integrity ${integrity}`] : []),
          '',
        ].join('\n')
      )
      .join('\n');
  const pnpm = (direct: Entry, peer?: Entry) =>
    [
      'lockfileVersion: 5.4',
      'packages:',
      ...[['', direct] as const, ...(peer ? [['_react@17.0.2', peer] as const] : [])].map(
        ([suffix, { integrity, resolved }]) =>
          `  /lodash/4.17.20${suffix}:\n    resolution: ${JSON.stringify({ integrity, tarball: resolved })}`
      ),
      '',
    ].join('\n');
  const changes = (
    kind: 'package-lock' | 'yarn-lock' | 'pnpm-lock',
    before: string,
    after: string
  ) => diffLockfiles(kind, before, after, 'lock').map((delta) => delta.kind);

  const kinds = [
    ['package-lock', npm],
    ['yarn-lock', yarn],
    ['pnpm-lock', pnpm],
  ] as const;

  it.each(kinds)('shows a new digest beside an unchanged copy (%s)', (kind, lock) => {
    const changed = lock(clean, entry('sha512-BBBB'));
    expect(changes(kind, lock(clean, clean), changed)).toEqual(['integrity_changed_same_version']);
    expect(changes(kind, lock(clean), changed)).toEqual(['integrity_changed_same_version']);
  });

  it.each(kinds)('shows a new address that has no digest (%s)', (kind, lock) => {
    const changed = lock(clean, entry(undefined, url('left-pad')));
    expect(changes(kind, lock(clean, clean), changed)).toEqual(['integrity_changed_same_version']);
    // The same lockfile on both sides is no change.
    expect(changes(kind, changed, changed)).toEqual([]);
  });

  it.each(kinds)('says nothing about a second copy of the same files (%s)', (kind, lock) => {
    // Another peer variant is a change of the graph, not of the files.
    const expected = kind === 'pnpm-lock' ? ['source_changed'] : [];
    expect(changes(kind, lock(clean), lock(clean, clean))).toEqual(expected);
  });

  it('calls a crate of one version from a second source added', () => {
    const crate = (source: string, checksum = '') =>
      `[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "${source}"\n${checksum}\n`;
    const registry = crate(
      'registry+https://github.com/rust-lang/crates.io-index',
      `checksum = "${'a'.repeat(64)}"`
    );
    const git = crate('git+https://example.com/serde#0a1b2c3d');
    const deltas = diffLockfiles('cargo-lock', registry, registry + git, 'Cargo.lock');
    expect(deltas.map((delta) => delta.kind)).toEqual(['added']);
  });

  it('calls a copy with only a stronger digest, or with none and no address, added', () => {
    const sha1 = entry('sha1-aaaa');
    expect(changes('package-lock', npm(sha1), npm(sha1, clean))).toEqual(['added']);
    expect(changes('package-lock', npm(clean), npm(clean, {}))).toEqual(['added']);
  });
});

describe('many entries of one package', () => {
  // Every alias of one package is compared under that package's name, and the lockfile is text of a
  // pull request, so the work may not grow with the square of their number.
  const aliases = (count: number, entry: (index: number) => object): LockedPackage[] =>
    parsePackageLockfile(
      JSON.stringify({
        lockfileVersion: 1,
        dependencies: Object.fromEntries(
          Array.from({ length: count }, (_, index) => [`alias-${String(index)}`, entry(index)])
        ),
      })
    );
  const diff = (before: LockedPackage[], after: LockedPackage[]) =>
    diffParsedLockfiles('package-lock', before, after, 'package-lock.json');
  const count = 20_000;

  it('pairs unchanged and changed entries in time that grows with their number', () => {
    const at = (integrity: string) =>
      aliases(count, (index) => ({ version: `npm:lodash@4.17.${String(index)}`, integrity }));
    const started = performance.now();
    expect(diff(at('sha512-a'), at('sha512-a').reverse())).toEqual([]);
    const changed = diff(at('sha512-a'), at('sha512-b').reverse());
    expect(changed).toHaveLength(count);
    expect(changed.every((delta) => delta.before?.version === delta.after?.version)).toBe(true);
    expect(changed.every((delta) => delta.kind === 'integrity_changed_same_version')).toBe(true);
    expect(performance.now() - started).toBeLessThan(10_000);
  }, 60_000);

  it('pairs entries of one version in the order they are written', () => {
    const of = (digests: readonly string[]) =>
      aliases(digests.length, (index) => ({
        version: 'npm:lodash@4.17.20',
        integrity: digests[index],
      }));
    const deltas = diff(
      of(['sha512-a', 'sha512-b', 'sha512-c']),
      of(['sha512-d', 'sha512-b', 'sha512-e'])
    );
    expect(deltas.map((delta) => [delta.before?.integrity, delta.after?.integrity])).toEqual([
      ['sha512-a', 'sha512-d'],
      ['sha512-c', 'sha512-e'],
    ]);
  });
});

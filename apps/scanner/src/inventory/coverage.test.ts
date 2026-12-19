// What a sync sees but does not read: a lockfile of a kind it has no parser for, and a manifest
// that declares dependencies with no lockfile that pins them, beside it or above it.

import { describe, expect, it } from 'vitest';
import {
  isLockfile,
  languagesNotRead,
  manifestGaps,
  unreadLockfile,
  unreadManifests,
} from './coverage.js';

describe('lockfiles', () => {
  it('knows the lockfiles it reads and those it does not', () => {
    for (const read of [
      'pnpm-lock.yaml',
      'apps/a/package-lock.json',
      'integrations/x/npm-shrinkwrap.json',
      'integrations/y/yarn.lock',
      'deno.lock',
      'native/Cargo.lock',
      'tools/ml/uv.lock',
      'poetry.lock',
      'tools/ml/requirements-source-v4.lock',
    ]) {
      expect([read, isLockfile(read), unreadLockfile(read)]).toEqual([read, true, false]);
    }
    for (const unread of [
      'Gemfile.lock',
      'web/composer.lock',
      'go.sum',
      'bun.lockb',
      'bun.lock',
      'ios/Package.resolved',
      'tools/odd.lock',
    ]) {
      expect([unread, isLockfile(unread), unreadLockfile(unread)]).toEqual([unread, true, true]);
    }
  });

  it('does not take a file named like a lockfile for one, or read test data', () => {
    for (const other of [
      'apps/hub/src/data/resources/pinouts/wiring/nema-twist-lock.json',
      'scripts/opengrep/rules/detected-pgp-private-key-block.yaml',
      'package.json',
      'node_modules/x/Gemfile.lock',
      'test/fixtures/Gemfile.lock',
    ]) {
      expect([other, unreadLockfile(other)]).toEqual([other, false]);
    }
  });
});

describe('manifests', () => {
  const lockfiles = ['pnpm-lock.yaml', 'tools/ml/uv.lock', 'integrations/x/npm-shrinkwrap.json'];

  it('accepts a manifest with a lockfile beside it or above it, or with nothing to pin', () => {
    expect(
      manifestGaps(lockfiles, [
        { path: 'apps/hub/package.json', text: '{"dependencies": {"react": "^19.0.0"}}' },
        { path: 'integrations/x/package.json', text: '{"dependencies": {"ws": "8.23.1"}}' },
        { path: 'tools/ml/pyproject.toml', text: '[project]\ndependencies = ["numpy>=2"]\n' },
        { path: 'empty/package.json', text: '{"name": "empty", "engines": {"node": "24"}}' },
        { path: 'pins/pyproject.toml', text: '[project]\ndependencies = ["numpy==2.5.5"]\n' },
        { path: 'none/pyproject.toml', text: '[project]\ndependencies = []\n' },
      ])
    ).toEqual([]);
  });

  it('reports a manifest with dependencies and no lockfile, and unpinned Python dependencies', () => {
    expect(
      manifestGaps(
        // A lockfile in a sibling folder pins nothing here.
        ['other/pnpm-lock.yaml'],
        [
          { path: 'pkg/package.json', text: '{"devDependencies": {"vitest": "^3.0.0"}}' },
          { path: 'py/pyproject.toml', text: '[project]\ndependencies = ["requests>=2"]\n' },
          {
            path: 'poetry/pyproject.toml',
            text: '[tool.poetry.dependencies]\npython = "^3.12"\nflask = "^3.0"\n',
          },
          { path: 'bad/package.json', text: '{not json' },
        ]
      )
    ).toEqual([
      { path: 'pkg/package.json', reason: 'no_lockfile' },
      { path: 'py/pyproject.toml', reason: 'unpinned' },
      { path: 'poetry/pyproject.toml', reason: 'unpinned' },
      { path: 'bad/package.json', reason: 'parse_error' },
    ]);
  });
});

describe('manifests and languages the inventory does not read (phase 6E)', () => {
  const NL = String.fromCharCode(10);
  // Cut from acme-plugins: its root CMakeLists.txt fetches JUCE at build time.
  const FETCHES = [
    'include(FetchContent)',
    'FetchContent_Declare(',
    '  juce',
    '  GIT_REPOSITORY https://github.com/juce-framework/JUCE.git',
    '  GIT_TAG 8.0.4',
    ')',
  ].join(NL);
  const PLAIN = [
    'add_library(governor STATIC src/governor.cpp)',
    'target_link_libraries(x y)',
  ].join(NL);

  it('names a manifest of an ecosystem it does not read, unless its lockfile is beside it', () => {
    const paths = [
      '.gitmodules',
      'CMakeLists.txt',
      'plugins/governor/CMakeLists.txt',
      'cmake/Sparkle.cmake',
      'vcpkg.json',
      'svc/go.mod',
      'svc/go.sum',
      'web/Gemfile',
      'app/Package.swift',
      'android/build.gradle.kts',
      'java/pom.xml',
      'tools/Tool.csproj',
      'tests/fixtures/CMakeLists.txt',
      'node_modules/x/CMakeLists.txt',
    ];
    const texts = new Map([
      ['CMakeLists.txt', FETCHES],
      ['plugins/governor/CMakeLists.txt', PLAIN],
      ['cmake/Sparkle.cmake', ['ExternalProject_Add(sparkle', '  URL https://x/y.tgz)'].join(NL)],
    ]);
    expect(unreadManifests(paths, (file) => texts.get(file))).toEqual([
      { path: '.gitmodules', reason: 'unread_manifest' },
      { path: 'CMakeLists.txt', reason: 'unread_manifest' },
      { path: 'android/build.gradle.kts', reason: 'unread_manifest' },
      { path: 'app/Package.swift', reason: 'unread_manifest' },
      { path: 'cmake/Sparkle.cmake', reason: 'unread_manifest' },
      { path: 'java/pom.xml', reason: 'unread_manifest' },
      { path: 'tools/Tool.csproj', reason: 'unread_manifest' },
      { path: 'vcpkg.json', reason: 'unread_manifest' },
      { path: 'web/Gemfile', reason: 'unread_manifest' },
    ]);
  });

  it('a CMake file it cannot read is named, never skipped', () => {
    expect(unreadManifests(['CMakeLists.txt'], () => undefined)).toEqual([
      { path: 'CMakeLists.txt', reason: 'unread_manifest' },
    ]);
  });

  it('counts the source files of languages whose dependencies it reads no file of', () => {
    expect(
      languagesNotRead([
        'src/governor.cpp',
        'src/governor.h',
        'src/mac/Bridge.mm',
        'src/view.c',
        'app/Updater.swift',
        'svc/main.go',
        'apps/hub/src/App.tsx',
        'tools/ml/train.py',
        'crates/a/src/lib.rs',
        'vendor/lib/x.cpp',
        'tests/fixtures/sample.go',
      ])
    ).toEqual([
      { language: 'C and C++', files: 4 },
      { language: 'Go', files: 1 },
      { language: 'Swift', files: 1 },
    ]);
    expect(languagesNotRead(['a.ts', 'b.py'])).toEqual([]);
  });
});

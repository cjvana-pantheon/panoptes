import { chmod, mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { findingReachabilitySchema } from '@panoptes/core';
import { describe, expect, it } from 'vitest';
import {
  analyzePackageReachability,
  buildRepoImportIndex,
  extractGoImports,
  extractJsTsImports,
  extractPnpmPackageName,
  extractPythonImports,
  extractRustImports,
  extractVulnerableSymbols,
  normalizeNpmSpecifier,
  normalizePypiImportName,
  resolveReachabilityEcosystem,
} from './reachability.js';
import { scanTree } from './scan.js';

async function writeFixtureFiles(root: string, files: Record<string, string>): Promise<string[]> {
  const paths: string[] = [];
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(root, rel);
    await mkdir(path.dirname(full), { recursive: true });
    await writeFile(full, content, 'utf8');
    paths.push(rel);
  }
  return paths;
}

describe('static package reachability extractors', () => {
  it('extracts JS/TS ESM, CJS, dynamic import, re-export, scoped, and subpath imports accurately', () => {
    expect(normalizeNpmSpecifier('@scope/pkg/sub/path')).toBe('@scope/pkg');
    expect(normalizeNpmSpecifier('lodash/merge')).toBe('lodash');
    expect(normalizeNpmSpecifier('./local')).toBeNull();
    expect(normalizeNpmSpecifier('../parent')).toBeNull();
    expect(normalizeNpmSpecifier('node:crypto')).toBeNull();
    expect(normalizeNpmSpecifier('fs/promises')).toBeNull();
    expect(normalizeNpmSpecifier('@/components/button')).toBeNull();

    const code = [
      "import defaultLodash from 'lodash/debounce';", // line 1
      'import {', // line 2
      '  parse,', // line 3
      "} from '@northwind/parser/v2';", // line 4
      "export { helper } from '@northwind/utils/extra';", // line 5
      "export * from 'axios/lib/core';", // line 6
      "import 'reflect-metadata';", // line 7
      "const yaml = require('js-yaml');", // line 8
      "const dyn = await import('@scope/dyn-pkg/entry');", // line 9
      "import { readFile } from 'node:fs/promises';", // line 10 (ignored)
      "import local from './local';", // line 11 (ignored)
      "import alias from '@/lib/api';", // line 12 (ignored)
      "// import fake from 'commented-out';", // line 13 (ignored)
      "/* require('block-commented') */", // line 14 (ignored)
      'const re = /`/;', // line 15 (regex literal must not swallow later imports)
      "const sql = `SELECT * FROM 'not-a-pkg'`;", // line 16 (template string ignored)
      "const realAfterRegex = require('tar/lib/unpack');", // line 17
    ].join('\n');

    expect(extractJsTsImports(code)).toEqual([
      { pkg: 'lodash', line: 1 },
      { pkg: '@northwind/parser', line: 2 },
      { pkg: '@northwind/utils', line: 5 },
      { pkg: 'axios', line: 6 },
      { pkg: 'reflect-metadata', line: 7 },
      { pkg: 'js-yaml', line: 8 },
      { pkg: '@scope/dyn-pkg', line: 9 },
      { pkg: 'tar', line: 17 },
    ]);
  });

  it('extracts Python imports, maps PyPI aliases, and ignores comments, docstrings, and relative imports', () => {
    expect(normalizePypiImportName('PyYAML')).toBe('yaml');
    expect(normalizePypiImportName('Pillow')).toBe('pil');
    expect(normalizePypiImportName('beautifulsoup4')).toBe('bs4');
    expect(normalizePypiImportName('python-jose')).toBe('jose');
    expect(normalizePypiImportName('python-dotenv')).toBe('dotenv');
    expect(normalizePypiImportName('PyJWT')).toBe('jwt');
    expect(normalizePypiImportName('scikit-learn')).toBe('sklearn');
    expect(normalizePypiImportName('opencv-python')).toBe('cv2');
    expect(normalizePypiImportName('psycopg2-binary')).toBe('psycopg2');
    expect(normalizePypiImportName('cryptography')).toBe('cryptography');
    expect(normalizePypiImportName('urllib3')).toBe('urllib3');
    expect(normalizePypiImportName('requests')).toBe('requests');
    expect(normalizePypiImportName('my-custom-pkg')).toBe('my_custom_pkg');

    const py = [
      '"""',
      'import fake_in_docstring',
      'from also_fake import nope',
      '"""',
      '# import commented_pkg',
      'import yaml, requests as req', // line 6
      'from bs4.element import Tag', // line 7
      'from PIL import Image', // line 8
      'from .local_mod import helper', // line 9 (ignored)
      'from ..shared import utils', // line 10 (ignored)
      'msg = "import fake_in_string"', // line 11 (ignored)
      'from jose import jwt', // line 12
    ].join('\n');

    expect(extractPythonImports(py)).toEqual([
      { pkg: 'yaml', line: 6 },
      { pkg: 'requests', line: 6 },
      { pkg: 'bs4', line: 7 },
      { pkg: 'pil', line: 8 },
      { pkg: 'jose', line: 12 },
    ]);
  });

  it('extracts Go single and multiline block imports while ignoring comments', () => {
    const go = [
      'package main',
      '',
      '// import "example.com/commented"',
      'import "github.com/gin-gonic/gin"', // line 4
      'import (', // line 5
      '  "context"', // line 6
      '  h2 "golang.org/x/net/http2"', // line 7
      '  _ "github.com/lib/pq"', // line 8
      '  /* "example.com/block-commented" */', // line 9
      '  "golang.org/x/net2/other"', // line 10
      ')',
    ].join('\n');

    expect(extractGoImports(go)).toEqual([
      { pkg: 'github.com/gin-gonic/gin', line: 4 },
      { pkg: 'context', line: 6 },
      { pkg: 'golang.org/x/net/http2', line: 7 },
      { pkg: 'github.com/lib/pq', line: 8 },
      { pkg: 'golang.org/x/net2/other', line: 10 },
    ]);
  });

  it('extracts Rust use and extern crate declarations and ignores std/crate/self/super', () => {
    const rs = [
      'use std::collections::HashMap;', // ignored
      'use crate::internal::Config;', // ignored
      'use self::local::Item;', // ignored
      'use super::parent::Helper;', // ignored
      '// use fake_crate::Nope;', // ignored
      'use foo_bar::baz::Runner;', // line 6
      'pub use ::serde_json::Value;', // line 7
      'extern crate openssl_sys as ffi;', // line 8
    ].join('\n');

    expect(extractRustImports(rs)).toEqual([
      { pkg: 'foo_bar', line: 6 },
      { pkg: 'serde_json', line: 7 },
      { pkg: 'openssl_sys', line: 8 },
    ]);
  });

  it('resolves ecosystem from scanner evidence or lockfile path cleanly', () => {
    expect(resolveReachabilityEcosystem('npm', null)).toBe('npm');
    expect(resolveReachabilityEcosystem('PyPI', null)).toBe('pypi');
    expect(resolveReachabilityEcosystem('Go', null)).toBe('go');
    expect(resolveReachabilityEcosystem('crates.io', null)).toBe('cargo');
    expect(resolveReachabilityEcosystem('gomod', null)).toBe('go');
    expect(resolveReachabilityEcosystem(null, 'apps/web/pnpm-lock.yaml')).toBe('npm');
    expect(resolveReachabilityEcosystem(null, 'services/ml/poetry.lock')).toBe('pypi');
    expect(resolveReachabilityEcosystem(null, 'cmd/api/go.mod')).toBe('go');
    expect(resolveReachabilityEcosystem(null, 'crates/engine/Cargo.lock')).toBe('cargo');
    expect(resolveReachabilityEcosystem('debian', 'Dockerfile')).toBe('unknown');
  });
});

describe('RepoImportIndex & analyzePackageReachability', () => {
  it('classifies JS/TS, Python, Go, and Rust packages across prod, test, devDependencies, unused direct, and transitive cases', async () => {
    const base = await mkdtemp(path.join(tmpdir(), 'panoptes-reach-'));
    try {
      await writeFixtureFiles(base, {
        'package.json': JSON.stringify({
          name: 'northwind-app',
          dependencies: {
            lodash: '4.17.20',
            '@northwind/sdk': '1.2.3',
            'unused-direct': '2.0.0',
          },
          devDependencies: {
            'dev-only-pkg': '1.0.0',
            'test-imported-pkg': '1.0.0',
          },
        }),
        'src/a.ts': "import { merge } from 'lodash/merge';\nexport const x = merge;\n",
        'src/b.ts': "import { get } from 'lodash';\nimport '@northwind/sdk/client';\n",
        'src/c.ts': "const l = require('lodash');\n",
        'src/d.ts': "export * from 'lodash/fp';\n",
        'src/e.ts': "const load = () => import('lodash/cloneDeep');\n",
        'src/f.ts': "import { uniq } from 'lodash';\n", // 6th prod site (sites capped at 5)
        'src/helper.test.ts': "import { mock } from 'test-imported-pkg';\nimport 'lodash';\n",
        'node_modules/transitive-pkg/index.js': "import 'should-be-skipped';\n",

        'pyproject.toml': [
          '[project]',
          'name = "northwind-py"',
          'dependencies = ["PyYAML>=6.0", "urllib3>=2.0"]',
          '[project.optional-dependencies]',
          'test = ["beautifulsoup4>=4.12"]',
        ].join('\n'),
        'requirements-dev.txt': 'python-dotenv==1.0.1\n',
        'service/config.py': 'import yaml\nfrom yaml.loader import SafeLoader\n',
        'tests/test_parser.py': 'from bs4 import BeautifulSoup\n',

        'go.mod': [
          'module example.com/northwind',
          'go 1.24',
          'require (',
          '  golang.org/x/net v0.25.0',
          '  github.com/unused/go-direct v1.0.0',
          '  github.com/transitive/indirect v0.1.0 // indirect',
          ')',
        ].join('\n'),
        'cmd/server/main.go': [
          'package main',
          'import (',
          '  "golang.org/x/net/http2"',
          '  "golang.org/x/net2/unrelated"',
          ')',
        ].join('\n'),

        'Cargo.toml': [
          '[package]',
          'name = "northwind-rs"',
          'version = "0.1.0"',
          '[dependencies]',
          'foo-bar = "1.0"',
          'unused-crate = "0.5"',
          '[dev-dependencies]',
          'dev-crate = "0.2"',
        ].join('\n'),
        'crates/core/src/lib.rs': 'use foo_bar::baz;\n',
      });

      const index = await buildRepoImportIndex(base);
      expect(index.truncated).toBe(false);
      expect(index.skippedSymlinks).toBe(0);

      // 1. JS/TS prod imported: cites at most 5 prod sites even when 6 exist
      const lodash = analyzePackageReachability(index, {
        packageName: 'lodash',
        ecosystem: 'npm',
      });
      expect(findingReachabilitySchema.parse(lodash)).toEqual(lodash);
      expect(lodash.status).toBe('direct_prod_imported');
      expect(lodash.confidence).toBe('high');
      expect(lodash.direct_dependency).toBe(true);
      expect(lodash.dev_dependency).toBe(false);
      expect(lodash.prod_import_count).toBe(6);
      expect(lodash.test_import_count).toBe(1);
      expect(lodash.import_sites).toHaveLength(5);
      expect(lodash.import_sites.every((s) => s.scope === 'prod')).toBe(true);
      expect(lodash.import_sites[0]).toEqual({ path: 'src/a.ts', line: 1, scope: 'prod' });

      // 2. Scoped npm package imported in prod
      const scoped = analyzePackageReachability(index, {
        packageName: '@northwind/sdk',
        ecosystem: 'npm',
      });
      expect(scoped.status).toBe('direct_prod_imported');
      expect(scoped.import_sites).toEqual([{ path: 'src/b.ts', line: 2, scope: 'prod' }]);

      // 3. Test-only imported package -> dev_or_test_only (high)
      const testOnly = analyzePackageReachability(index, {
        packageName: 'test-imported-pkg',
        ecosystem: 'npm',
      });
      expect(testOnly.status).toBe('dev_or_test_only');
      expect(testOnly.confidence).toBe('high');
      expect(testOnly.prod_import_count).toBe(0);
      expect(testOnly.test_import_count).toBe(1);
      expect(testOnly.import_sites).toEqual([
        { path: 'src/helper.test.ts', line: 1, scope: 'test_or_fixture' },
      ]);

      // 4. devDependencies-only without imports -> dev_or_test_only (medium)
      const devOnly = analyzePackageReachability(index, {
        packageName: 'dev-only-pkg',
        ecosystem: 'npm',
      });
      expect(devOnly.status).toBe('dev_or_test_only');
      expect(devOnly.confidence).toBe('medium');
      expect(devOnly.direct_dependency).toBe(false);
      expect(devOnly.dev_dependency).toBe(true);
      expect(devOnly.import_sites).toEqual([]);

      // 5. Direct dependency without static imports -> not_imported_in_source (medium)
      const unusedDirect = analyzePackageReachability(index, {
        packageName: 'unused-direct',
        ecosystem: 'npm',
      });
      expect(unusedDirect.status).toBe('not_imported_in_source');
      expect(unusedDirect.confidence).toBe('medium');
      expect(unusedDirect.direct_dependency).toBe(true);

      // 6. Transitive lockfile-only dependency -> transitive_or_unknown (low)
      const transitive = analyzePackageReachability(index, {
        packageName: 'transitive-pkg',
        ecosystem: 'npm',
      });
      expect(transitive.status).toBe('transitive_or_unknown');
      expect(transitive.confidence).toBe('low');
      expect(transitive.direct_dependency).toBe(false);
      expect(transitive.dev_dependency).toBe(false);

      // 7. Python alias match (PyYAML -> yaml) in prod
      const pyyaml = analyzePackageReachability(index, {
        packageName: 'PyYAML',
        ecosystem: 'PyPI',
      });
      expect(pyyaml.status).toBe('direct_prod_imported');
      expect(pyyaml.confidence).toBe('high');
      expect(pyyaml.ecosystem).toBe('pypi');
      expect(pyyaml.direct_dependency).toBe(true);
      expect(pyyaml.prod_import_count).toBe(2);
      expect(pyyaml.import_sites).toEqual([
        { path: 'service/config.py', line: 1, scope: 'prod' },
        { path: 'service/config.py', line: 2, scope: 'prod' },
      ]);

      // 8. Python test-only alias (beautifulsoup4 -> bs4) in tests/
      const bs4 = analyzePackageReachability(index, {
        packageName: 'beautifulsoup4',
        ecosystem: 'PyPI',
      });
      expect(bs4.status).toBe('dev_or_test_only');
      expect(bs4.confidence).toBe('high');
      expect(bs4.import_sites).toEqual([
        { path: 'tests/test_parser.py', line: 1, scope: 'test_or_fixture' },
      ]);

      // 9. Python dev requirements-dev.txt only
      const dotenv = analyzePackageReachability(index, {
        packageName: 'python-dotenv',
        ecosystem: 'PyPI',
      });
      expect(dotenv.status).toBe('dev_or_test_only');
      expect(dotenv.confidence).toBe('medium');

      // 10. Go module prefix match (golang.org/x/net matches golang.org/x/net/http2, NOT net2)
      const goNet = analyzePackageReachability(index, {
        packageName: 'golang.org/x/net',
        ecosystem: 'Go',
      });
      expect(goNet.status).toBe('direct_prod_imported');
      expect(goNet.confidence).toBe('high');
      expect(goNet.direct_dependency).toBe(true);
      expect(goNet.import_sites).toEqual([{ path: 'cmd/server/main.go', line: 3, scope: 'prod' }]);

      // Go indirect dependency in go.mod is NOT marked direct
      const goIndirect = analyzePackageReachability(index, {
        packageName: 'github.com/transitive/indirect',
        ecosystem: 'Go',
      });
      expect(goIndirect.status).toBe('transitive_or_unknown');
      expect(goIndirect.direct_dependency).toBe(false);

      // 11. Rust crate match (foo-bar -> foo_bar) + Cargo dev-dependencies
      const rustCrate = analyzePackageReachability(index, {
        packageName: 'foo-bar',
        ecosystem: 'crates.io',
      });
      expect(rustCrate.status).toBe('direct_prod_imported');
      expect(rustCrate.confidence).toBe('high');
      expect(rustCrate.direct_dependency).toBe(true);
      expect(rustCrate.import_sites).toEqual([
        { path: 'crates/core/src/lib.rs', line: 1, scope: 'prod' },
      ]);

      const rustDev = analyzePackageReachability(index, {
        packageName: 'dev-crate',
        ecosystem: 'cargo',
      });
      expect(rustDev.status).toBe('dev_or_test_only');
      expect(rustDev.confidence).toBe('medium');
    } finally {
      await rm(base, { recursive: true, force: true });
    }
  });

  it('refuses symlink traversal outside the repository and fails closed on file-cap truncation', async () => {
    const base = await mkdtemp(path.join(tmpdir(), 'panoptes-reach-sec-'));
    const repo = path.join(base, 'repo');
    const outside = path.join(base, 'outside');
    try {
      await mkdir(repo, { recursive: true });
      await mkdir(outside, { recursive: true });
      await writeFile(path.join(outside, 'secret.ts'), "import 'escaped-pkg';\n", 'utf8');
      await writeFixtureFiles(repo, {
        'package.json': JSON.stringify({
          dependencies: { 'escaped-pkg': '1.0.0', 'alpha-pkg': '1.0.0', 'beta-pkg': '1.0.0' },
        }),
        'src/a.ts': "import 'alpha-pkg';\n",
        'src/b.ts': "import 'beta-pkg';\n",
      });
      await symlink(path.join(outside, 'secret.ts'), path.join(repo, 'src', 'escape-file.ts'));
      await symlink(outside, path.join(repo, 'src', 'escape-dir'));

      const index = await buildRepoImportIndex(repo);
      expect(index.skippedSymlinks).toBeGreaterThanOrEqual(2);
      const escaped = analyzePackageReachability(index, {
        packageName: 'escaped-pkg',
        ecosystem: 'npm',
      });
      expect(escaped.prod_import_count).toBe(0);
      expect(escaped.status).toBe('not_imported_in_source');

      // Truncated index (maxFiles: 1) fails closed for uninspected packages while preserving
      // proven production imports.
      const truncated = await buildRepoImportIndex(repo, { maxFiles: 1 });
      expect(truncated.truncated).toBe(true);
      expect(
        analyzePackageReachability(truncated, { packageName: 'alpha-pkg', ecosystem: 'npm' }).status
      ).toBe('direct_prod_imported');
      const uninspected = analyzePackageReachability(truncated, {
        packageName: 'beta-pkg',
        ecosystem: 'npm',
      });
      expect(uninspected.status).toBe('transitive_or_unknown');
      expect(uninspected.confidence).toBe('low');
    } finally {
      await rm(base, { recursive: true, force: true });
    }
  });

  it('enriches OSV and Trivy SCA findings in scanTree while keeping all findings open (fail-closed)', async () => {
    const base = await mkdtemp(path.join(tmpdir(), 'panoptes-reach-tree-'));
    const tree = path.join(base, 'tree');
    const home = path.join(base, 'home');
    const out = path.join(base, 'out');
    const ignore = path.join(base, 'ignore');
    const bins = path.join(base, 'bins');
    try {
      for (const dir of [tree, home, out, ignore, bins]) await mkdir(dir, { recursive: true });

      const writtenPaths = await writeFixtureFiles(tree, {
        'package.json': JSON.stringify({
          name: 'acme-service',
          dependencies: {
            lodash: '4.17.20',
            'unused-lib': '1.0.0',
          },
          devDependencies: {
            'dev-tool': '2.0.0',
          },
        }),
        'package-lock.json': JSON.stringify({ name: 'acme-service', lockfileVersion: 3 }),
        'src/app.ts': "import { merge } from 'lodash/merge';\nexport const run = merge;\n",
        'src/app.test.ts': "import 'dev-tool';\n",
      });

      const osvStandIn = `#!/usr/bin/env node
const payload = {
  results: [
    {
      source: { path: 'package-lock.json', type: 'lockfile' },
      packages: [
        {
          package: { name: 'lodash', version: '4.17.20', ecosystem: 'npm' },
          vulnerabilities: [{ id: 'GHSA-1111-2222-3333', summary: 'Prototype pollution in lodash', database_specific: { severity: 'HIGH' } }],
        },
        {
          package: { name: 'dev-tool', version: '2.0.0', ecosystem: 'npm' },
          vulnerabilities: [{ id: 'GHSA-4444-5555-6666', summary: 'Issue in dev-tool', database_specific: { severity: 'HIGH' } }],
        },
        {
          package: { name: 'unused-lib', version: '1.0.0', ecosystem: 'npm' },
          vulnerabilities: [{ id: 'GHSA-7777-8888-9999', summary: 'Issue in unused-lib', database_specific: { severity: 'MEDIUM' } }],
        },
      ],
    },
  ],
};
process.stdout.write(JSON.stringify(payload));
process.exit(1);
`;
      const trivyStandIn = `#!/usr/bin/env node
import { writeFileSync } from 'node:fs';
const args = process.argv.slice(2);
const outPath = args[args.indexOf('--output') + 1];
writeFileSync(outPath, JSON.stringify({
  SchemaVersion: 2,
  Results: [
    {
      Target: 'package-lock.json',
      Type: 'npm',
      Vulnerabilities: [
        {
          VulnerabilityID: 'CVE-2026-99999',
          PkgName: 'transitive-only',
          InstalledVersion: '0.1.0',
          FixedVersion: '0.1.1',
          Severity: 'HIGH',
          Title: 'Transitive issue',
        },
      ],
    },
    {
      Target: 'Dockerfile',
      Type: 'dockerfile',
      Misconfigurations: [
        {
          ID: 'DS002',
          AVDID: 'AVD-DS-0002',
          Title: 'Root user',
          Severity: 'HIGH',
          Status: 'FAIL',
        },
      ],
    },
  ],
}));
`;
      const osvBin = path.join(bins, 'osv-scanner');
      const trivyBin = path.join(bins, 'trivy');
      await writeFile(osvBin, osvStandIn, 'utf8');
      await writeFile(trivyBin, trivyStandIn, 'utf8');
      await chmod(osvBin, 0o755);
      await chmod(trivyBin, 0o755);

      const scanned = await scanTree(
        {
          scratchDir: base,
          optionalEngines: {
            osv: { command: osvBin, offline: true },
            trivy: { command: trivyBin },
          },
        },
        { tree, home, out, ignore },
        { paths: writtenPaths },
        new Set(writtenPaths),
        { signal: new AbortController().signal, heartbeat: () => Promise.resolve() }
      );

      // FAIL-CLOSED: all 3 OSV findings + 1 Trivy vuln + 1 Trivy misconfig remain in reports,
      // none dropped, none suppressed, original severities preserved!
      const byRule = new Map(scanned.reports.map((r) => [r.rule_id, r]));
      expect(byRule.get('osv:GHSA-1111-2222-3333')?.severity).toBe('high');
      expect(byRule.get('osv:GHSA-1111-2222-3333')?.suppression).toBeNull();
      expect(
        findingReachabilitySchema.parse(
          byRule.get('osv:GHSA-1111-2222-3333')?.evidence.reachability
        )
      ).toMatchObject({
        status: 'direct_prod_imported',
        confidence: 'high',
        package_name: 'lodash',
        ecosystem: 'npm',
        prod_import_count: 1,
        import_sites: [{ path: 'src/app.ts', line: 1, scope: 'prod' }],
      });

      expect(byRule.get('osv:GHSA-4444-5555-6666')?.severity).toBe('high');
      expect(byRule.get('osv:GHSA-4444-5555-6666')?.suppression).toBeNull();
      expect(
        findingReachabilitySchema.parse(
          byRule.get('osv:GHSA-4444-5555-6666')?.evidence.reachability
        )
      ).toMatchObject({
        status: 'dev_or_test_only',
        confidence: 'high',
        package_name: 'dev-tool',
        test_import_count: 1,
      });

      expect(byRule.get('osv:GHSA-7777-8888-9999')?.severity).toBe('medium');
      expect(
        findingReachabilitySchema.parse(
          byRule.get('osv:GHSA-7777-8888-9999')?.evidence.reachability
        )
      ).toMatchObject({
        status: 'not_imported_in_source',
        confidence: 'medium',
        package_name: 'unused-lib',
      });

      expect(byRule.get('trivy_vuln:CVE-2026-99999')?.severity).toBe('high');
      expect(
        findingReachabilitySchema.parse(
          byRule.get('trivy_vuln:CVE-2026-99999')?.evidence.reachability
        )
      ).toMatchObject({
        status: 'transitive_or_unknown',
        confidence: 'low',
        package_name: 'transitive-only',
      });

      // Non-SCA Trivy misconfiguration findings do not receive package reachability.
      expect(byRule.get('trivy_config:AVD-DS-0002')?.evidence.reachability).toBeUndefined();
    } finally {
      await rm(base, { recursive: true, force: true });
    }
  });
});

describe('function-level symbol reachability and transitive lockfile chains', () => {
  it('extracts vulnerable symbols from advisory patterns while rejecting generic stopwords and prose', () => {
    expect(extractVulnerableSymbols('Command injection in lodash.template()', 'lodash')).toEqual([
      'template',
    ]);
    expect(extractVulnerableSymbols('Arbitrary code execution via _.template()', 'lodash')).toEqual(
      ['template']
    );
    expect(
      extractVulnerableSymbols(
        'Signature bypass in `verify()` allows forged tokens',
        'jsonwebtoken'
      )
    ).toEqual(['verify']);
    expect(extractVulnerableSymbols('Arbitrary file overwrite via tar.extract', 'tar')).toEqual([
      'extract',
    ]);
    expect(extractVulnerableSymbols('Unsafe deserialization in yaml.load', 'PyYAML')).toEqual([
      'load',
    ]);
    expect(extractVulnerableSymbols('Prototype pollution in qs.parse', 'qs')).toEqual(['parse']);
    expect(extractVulnerableSymbols('ReDoS in marked.parse', 'marked')).toEqual(['parse']);
    expect(
      extractVulnerableSymbols('Prototype pollution in zipObjectDeep in lodash', 'lodash')
    ).toEqual(['zipObjectDeep']);
    expect(
      extractVulnerableSymbols('Memory corruption in ParseFrame in acme-codec', 'acme-codec')
    ).toEqual(['ParseFrame']);
    expect(
      extractVulnerableSymbols('Denial of service via unsafe_load in PyYAML', 'PyYAML')
    ).toEqual(['unsafe_load']);
    expect(
      extractVulnerableSymbols('Panic in serde_json::from_str on deep recursion', 'serde-json')
    ).toEqual(['from_str']);

    // Generic stopwords and plain English advisory summaries produce zero bogus matches.
    expect(
      extractVulnerableSymbols(
        'Bug in get() set() run() new() init() type() data() error() for lodash',
        'lodash'
      )
    ).toEqual([]);
    expect(extractVulnerableSymbols('Prototype pollution in lodash', 'lodash')).toEqual([]);
    expect(extractVulnerableSymbols('Arbitrary Code Execution in marked', 'marked')).toEqual([]);
  });

  it('distinguishes symbol_invoked_in_prod vs package_imported_symbol_unused vs symbol_unknown across languages', async () => {
    const base = await mkdtemp(path.join(tmpdir(), 'panoptes-reach-sym-'));
    try {
      await writeFixtureFiles(base, {
        'package.json': JSON.stringify({
          name: 'northwind-symbols',
          dependencies: {
            lodash: '4.17.20',
            jsonwebtoken: '9.0.0',
            tar: '6.1.0',
            qs: '6.10.0',
          },
        }),
        'src/render.ts': [
          "import _ from 'lodash';",
          'export const safe = _.merge({}, { a: 1 });',
        ].join('\n'),
        'src/auth.ts': [
          "import { verify } from 'jsonwebtoken';",
          'export const check = (t: string, k: string) => verify(t, k);',
        ].join('\n'),
        'src/archive.ts': [
          "const tar = require('tar');",
          'export const unpack = (f: string) => tar.extract({ file: f });',
        ].join('\n'),
        'src/query.ts': [
          "import * as qs from 'qs';",
          'export const out = qs.stringify({ ok: 1 });',
        ].join('\n'),
        // Test file invoking _.template() must NOT mark prod symbol_invoked_in_prod!
        'src/render.test.ts': [
          "import _ from 'lodash';",
          "export const t = _.template('<%= x %>');",
        ].join('\n'),

        'pyproject.toml': '[project]\nname = "northwind-py"\ndependencies = ["PyYAML>=6.0"]\n',
        'service/loader.py': [
          'from yaml import safe_load',
          'import yaml as y',
          'def read_cfg(raw):',
          '    return y.load(raw)',
        ].join('\n'),

        'Cargo.toml':
          '[package]\nname = "northwind-rs"\nversion = "0.1.0"\n[dependencies]\nserde-json = "1.0"\n',
        'src/lib.rs': [
          'use serde_json::from_str;',
          'pub fn decode(s: &str) { let _ = from_str::<String>(s); }',
        ].join('\n'),
      });

      const index = await buildRepoImportIndex(base);

      // lodash imported in prod (only _.merge), vulnerable symbol template() NOT matched in prod.
      const lodashUnused = analyzePackageReachability(index, {
        packageName: 'lodash',
        ecosystem: 'npm',
        advisoryText: 'Command injection in lodash.template()',
      });
      expect(findingReachabilitySchema.parse(lodashUnused)).toEqual(lodashUnused);
      expect(lodashUnused.status).toBe('direct_prod_imported');
      expect(lodashUnused.symbol_reachability).toBe('package_imported_symbol_unused');
      expect(lodashUnused.vulnerable_symbols).toEqual(['template']);
      expect(lodashUnused.invoked_symbols).toEqual([]);
      expect(lodashUnused.rationale).toContain('Package lodash imported in prod');
      expect(lodashUnused.rationale).toContain('template()');
      expect(lodashUnused.rationale).toContain('verify dynamic usage before dismissing');

      // jsonwebtoken `import { verify }` matched statically -> symbol_invoked_in_prod.
      const jwtInvoked = analyzePackageReachability(index, {
        packageName: 'jsonwebtoken',
        ecosystem: 'npm',
        advisoryText: 'Auth bypass in `verify()` allows forged JWTs',
      });
      expect(jwtInvoked.symbol_reachability).toBe('symbol_invoked_in_prod');
      expect(jwtInvoked.vulnerable_symbols).toEqual(['verify']);
      expect(jwtInvoked.invoked_symbols).toEqual(['verify']);

      // tar CJS `tar.extract(...)` matched statically -> symbol_invoked_in_prod.
      const tarInvoked = analyzePackageReachability(index, {
        packageName: 'tar',
        ecosystem: 'npm',
        advisoryText: 'Arbitrary file write via tar.extract',
      });
      expect(tarInvoked.symbol_reachability).toBe('symbol_invoked_in_prod');
      expect(tarInvoked.invoked_symbols).toEqual(['extract']);

      // qs imports stringify only, advisory mentions qs.parse -> package_imported_symbol_unused.
      const qsUnused = analyzePackageReachability(index, {
        packageName: 'qs',
        ecosystem: 'npm',
        advisoryText: 'Prototype pollution in qs.parse',
      });
      expect(qsUnused.symbol_reachability).toBe('package_imported_symbol_unused');
      expect(qsUnused.vulnerable_symbols).toEqual(['parse']);
      expect(qsUnused.invoked_symbols).toEqual([]);

      // Advisory with no extractable symbol -> symbol_unknown.
      const genericAdvisory = analyzePackageReachability(index, {
        packageName: 'lodash',
        ecosystem: 'npm',
        advisoryText: 'Prototype pollution in lodash',
      });
      expect(genericAdvisory.symbol_reachability).toBe('symbol_unknown');
      expect(genericAdvisory.vulnerable_symbols).toBeUndefined();

      // Python `y.load(raw)` matched for PyYAML `yaml.load` -> symbol_invoked_in_prod.
      const pyyamlInvoked = analyzePackageReachability(index, {
        packageName: 'PyYAML',
        ecosystem: 'PyPI',
        advisoryText: 'Arbitrary code execution in yaml.load',
      });
      expect(pyyamlInvoked.symbol_reachability).toBe('symbol_invoked_in_prod');
      expect(pyyamlInvoked.invoked_symbols).toEqual(['load']);

      // Rust `use serde_json::from_str` matched -> symbol_invoked_in_prod.
      const rustInvoked = analyzePackageReachability(index, {
        packageName: 'serde-json',
        ecosystem: 'crates.io',
        advisoryText: 'Recursion overflow in serde_json::from_str',
      });
      expect(rustInvoked.symbol_reachability).toBe('symbol_invoked_in_prod');
      expect(rustInvoked.invoked_symbols).toEqual(['from_str']);
    } finally {
      await rm(base, { recursive: true, force: true });
    }
  });

  it('traces shortest transitive lockfile chains across pnpm-lock.yaml (v6 & v9), package-lock.json (v2/v3), and Cargo.lock with via_direct_prod_import', async () => {
    expect(extractPnpmPackageName('multer@1.4.5')).toBe('multer');
    expect(extractPnpmPackageName('/@scope/pkg@2.0.0(react@18.2.0)')).toBe('@scope/pkg');

    // 1. pnpm-lock.yaml v9 (`importers` + `snapshots`)
    const pnpmV9Dir = await mkdtemp(path.join(tmpdir(), 'panoptes-reach-pnpm9-'));
    try {
      await writeFixtureFiles(pnpmV9Dir, {
        'package.json': JSON.stringify({
          name: 'northwind-upload',
          dependencies: { multer: '1.4.5', 'unused-web': '1.0.0' },
        }),
        'pnpm-lock.yaml': [
          "lockfileVersion: '9.0'",
          'importers:',
          '  .:',
          '    dependencies:',
          '      multer:',
          '        specifier: ^1.4.5',
          '        version: 1.4.5',
          '      unused-web:',
          '        specifier: ^1.0.0',
          '        version: 1.0.0',
          'snapshots:',
          '  multer@1.4.5:',
          '    dependencies:',
          '      busboy: 1.6.0',
          '  busboy@1.6.0:',
          '    dependencies:',
          '      dicer: 0.3.1',
          '  dicer@0.3.1: {}',
          '  unused-web@1.0.0:',
          '    dependencies:',
          '      cold-leaf: 2.0.0',
          '  cold-leaf@2.0.0: {}',
        ].join('\n'),
        'src/upload.ts': [
          '// upload middleware',
          "import multer from 'multer';",
          'export const handler = multer();',
        ].join('\n'),
      });

      const idx = await buildRepoImportIndex(pnpmV9Dir);
      expect(idx.lockfilesParsed).toBe(1);

      const dicer = analyzePackageReachability(idx, { packageName: 'dicer', ecosystem: 'npm' });
      expect(findingReachabilitySchema.parse(dicer)).toEqual(dicer);
      expect(dicer.status).toBe('transitive_or_unknown');
      expect(dicer.transitive_chain).toEqual(['multer', 'busboy', 'dicer']);
      expect(dicer.via_direct_prod_import).toBe(true);
      expect(dicer.rationale).toBe(
        'Transitive via prod-imported direct dependency: multer -> busboy -> dicer (imported at src/upload.ts:2).'
      );

      // Transitive under an unimported direct dep -> via_direct_prod_import = false.
      const coldLeaf = analyzePackageReachability(idx, {
        packageName: 'cold-leaf',
        ecosystem: 'npm',
      });
      expect(coldLeaf.transitive_chain).toEqual(['unused-web', 'cold-leaf']);
      expect(coldLeaf.via_direct_prod_import).toBe(false);
    } finally {
      await rm(pnpmV9Dir, { recursive: true, force: true });
    }

    // 2. pnpm-lock.yaml v6 (`packages` with leading slash)
    const pnpmV6Dir = await mkdtemp(path.join(tmpdir(), 'panoptes-reach-pnpm6-'));
    try {
      await writeFixtureFiles(pnpmV6Dir, {
        'package.json': JSON.stringify({ dependencies: { '@northwind/gateway': '1.0.0' } }),
        'pnpm-lock.yaml': [
          "lockfileVersion: '6.0'",
          'dependencies:',
          '  "@northwind/gateway":',
          '    specifier: 1.0.0',
          '    version: 1.0.0',
          'packages:',
          '  /@northwind/gateway@1.0.0:',
          '    dependencies:',
          '      proxy-core: 2.1.0',
          '  /proxy-core@2.1.0:',
          '    dependencies:',
          '      vuln-leaf: 0.4.2',
          '  /vuln-leaf@0.4.2: {}',
        ].join('\n'),
        'src/gateway.ts': "import { start } from '@northwind/gateway';\nstart();\n",
      });
      const idx = await buildRepoImportIndex(pnpmV6Dir);
      const leaf = analyzePackageReachability(idx, { packageName: 'vuln-leaf', ecosystem: 'npm' });
      expect(leaf.transitive_chain).toEqual(['@northwind/gateway', 'proxy-core', 'vuln-leaf']);
      expect(leaf.via_direct_prod_import).toBe(true);
    } finally {
      await rm(pnpmV6Dir, { recursive: true, force: true });
    }

    // 3. package-lock.json (v3) + max depth 6 enforcement
    const npmLockDir = await mkdtemp(path.join(tmpdir(), 'panoptes-reach-npmlock-'));
    try {
      await writeFixtureFiles(npmLockDir, {
        'package.json': JSON.stringify({
          name: 'northwind-lock',
          dependencies: { multer: '1.4.5', d0: '1.0.0' },
        }),
        'package-lock.json': JSON.stringify({
          name: 'northwind-lock',
          lockfileVersion: 3,
          packages: {
            '': { dependencies: { multer: '^1.4.5', d0: '^1.0.0' } },
            'node_modules/multer': { version: '1.4.5', dependencies: { busboy: '^1.6.0' } },
            'node_modules/busboy': { version: '1.6.0', dependencies: { dicer: '0.3.1' } },
            'node_modules/dicer': { version: '0.3.1' },
            // 7-hop chain (exceeds max depth 6) must NOT return a chain.
            'node_modules/d0': { dependencies: { d1: '1.0.0' } },
            'node_modules/d1': { dependencies: { d2: '1.0.0' } },
            'node_modules/d2': { dependencies: { d3: '1.0.0' } },
            'node_modules/d3': { dependencies: { d4: '1.0.0' } },
            'node_modules/d4': { dependencies: { d5: '1.0.0' } },
            'node_modules/d5': { dependencies: { d6: '1.0.0' } },
            'node_modules/d6': { dependencies: { d7: '1.0.0' } },
            'node_modules/d7': { version: '1.0.0' },
          },
        }),
        'src/files.ts': "import multer from 'multer';\nimport 'd0';\nexport const m = multer;\n",
      });
      const idx = await buildRepoImportIndex(npmLockDir);
      const dicer = analyzePackageReachability(idx, { packageName: 'dicer', ecosystem: 'npm' });
      expect(dicer.transitive_chain).toEqual(['multer', 'busboy', 'dicer']);
      expect(dicer.via_direct_prod_import).toBe(true);

      const d6 = analyzePackageReachability(idx, { packageName: 'd6', ecosystem: 'npm' });
      expect(d6.transitive_chain).toEqual(['d0', 'd1', 'd2', 'd3', 'd4', 'd5', 'd6']);
      expect(d6.via_direct_prod_import).toBe(true);

      const d7 = analyzePackageReachability(idx, { packageName: 'd7', ecosystem: 'npm' });
      expect(d7.transitive_chain).toBeUndefined();
      expect(d7.via_direct_prod_import).toBeUndefined();
    } finally {
      await rm(npmLockDir, { recursive: true, force: true });
    }

    // 4. Cargo.lock transitive chain with hyphen/underscore crate normalization
    const cargoDir = await mkdtemp(path.join(tmpdir(), 'panoptes-reach-cargo-'));
    try {
      await writeFixtureFiles(cargoDir, {
        'Cargo.toml': [
          '[package]',
          'name = "northwind-edge"',
          'version = "0.1.0"',
          '[dependencies]',
          'acme-http = "1.0"',
        ].join('\n'),
        'Cargo.lock': [
          'version = 3',
          '',
          '[[package]]',
          'name = "northwind-edge"',
          'version = "0.1.0"',
          'dependencies = ["acme-http"]',
          '',
          '[[package]]',
          'name = "acme-http"',
          'version = "1.0.0"',
          'source = "registry+https://github.com/rust-lang/crates.io-index"',
          'dependencies = ["hyper-core 0.9.0"]',
          '',
          '[[package]]',
          'name = "hyper-core"',
          'version = "0.9.0"',
          'source = "registry+https://github.com/rust-lang/crates.io-index"',
          'dependencies = ["h2-frame 0.3.2 (registry+https://github.com/rust-lang/crates.io-index)"]',
          '',
          '[[package]]',
          'name = "h2-frame"',
          'version = "0.3.2"',
          'source = "registry+https://github.com/rust-lang/crates.io-index"',
        ].join('\n'),
        'src/main.rs': 'use acme_http::Server;\nfn main() { let _ = Server::bind; }\n',
      });
      const idx = await buildRepoImportIndex(cargoDir);
      const h2 = analyzePackageReachability(idx, {
        packageName: 'h2-frame',
        ecosystem: 'crates.io',
      });
      expect(findingReachabilitySchema.parse(h2)).toEqual(h2);
      expect(h2.status).toBe('transitive_or_unknown');
      expect(h2.transitive_chain).toEqual(['acme-http', 'hyper-core', 'h2-frame']);
      expect(h2.via_direct_prod_import).toBe(true);
      expect(h2.rationale).toBe(
        'Transitive via prod-imported direct dependency: acme-http -> hyper-core -> h2-frame (imported at src/main.rs:1).'
      );
    } finally {
      await rm(cargoDir, { recursive: true, force: true });
    }
  });
});

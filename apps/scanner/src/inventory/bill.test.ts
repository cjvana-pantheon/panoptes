// The CycloneDX bills the inventory sync files through report intake: one per workspace folder,
// holding only what intake accepts, with everything left out counted.

import { REPORT_BYTES, reportInput } from '@panoptes/core';
import { describe, expect, it } from 'vitest';
import { BILL_MAX_COMPONENTS, type BillRow, billsOf, workspaceOf } from './bill.js';

const row = (
  source_path: string,
  pkg: string,
  version: string,
  ecosystem = 'npm',
  kind = 'dependency'
): BillRow => ({ source_path, package: pkg, version, ecosystem, kind });

describe('workspaceOf', () => {
  it('is the folder of the file, the root for workflow files, and nothing intake cannot name', () => {
    expect(workspaceOf('pnpm-lock.yaml')).toBe('.');
    expect(workspaceOf('apps/web/package-lock.json')).toBe('apps/web');
    expect(workspaceOf('.github/workflows/ci.yml')).toBe('.');
    expect(workspaceOf('.github/actions/local/action.yml')).toBe('.');
    expect(workspaceOf('tools/ml/uv.lock')).toBe('tools/ml');
    for (const odd of ['my app/package-lock.json', 'a/../b/x.lock', `${'d/'.repeat(160)}x.lock`])
      expect(workspaceOf(odd), odd).toBeUndefined();
    // Every workspace named is one a report may carry.
    for (const ok of ['.', 'apps/web', 'tools/ml'])
      expect(reportInput.shape.workspace.safeParse(ok).success, ok).toBe(true);
  });
});

describe('billsOf', () => {
  it('builds one sorted, repeatable bill per workspace with package URLs', () => {
    const rows = [
      row('apps/web/package-lock.json', 'left-pad', '1.3.0'),
      row('pnpm-lock.yaml', 'left-pad', '1.3.0'),
      row('pnpm-lock.yaml', '@scope/pkg', '1.2.3'),
      row('pnpm-lock.yaml', '@scope/pkg', '1.2.3'),
      row('.github/workflows/ci.yml', 'actions/checkout', 'v6.0.1', 'github_actions', 'action'),
      row('Dockerfile', 'node', '24-slim', 'docker', 'image'),
      // Not components: a runtime pin and an override are inventory only.
      row('.nvmrc', 'node', '24', 'runtime', 'runtime'),
      row('package.json', 'left-pad', '1.3.0', 'npm', 'override'),
    ];
    const built = billsOf(rows);
    expect(built.bills.map((bill) => [bill.workspace, bill.components])).toEqual([
      ['.', 4],
      ['apps/web', 1],
    ]);
    expect(built).toMatchObject({ skippedComponents: 0, skippedWorkspaces: 0, tooLarge: 0 });
    const root = JSON.parse(built.bills[0]?.report ?? '{}') as {
      bomFormat: string;
      specVersion: string;
      components: Record<string, string>[];
    };
    expect([root.bomFormat, root.specVersion]).toEqual(['CycloneDX', '1.7']);
    expect(root.components).toEqual([
      { type: 'library', name: '@scope/pkg', version: '1.2.3', purl: 'pkg:npm/%40scope/pkg@1.2.3' },
      {
        type: 'library',
        name: 'actions/checkout',
        version: 'v6.0.1',
        purl: 'pkg:github/actions/checkout@v6.0.1',
      },
      { type: 'library', name: 'left-pad', version: '1.3.0', purl: 'pkg:npm/left-pad@1.3.0' },
      { type: 'container', name: 'node', version: '24-slim', purl: 'pkg:docker/node@24-slim' },
    ]);
    // The same rows in another order give the same documents, byte for byte.
    expect(billsOf([...rows].reverse()).bills).toEqual(built.bills);
  });

  it('leaves out what intake would refuse and counts it, rather than losing the whole bill', () => {
    const built = billsOf([
      row('package-lock.json', 'left-pad', '1.3.0'),
      // A digest pin, a registry with a port, a URL version and an over-long name.
      row('Dockerfile', 'node', 'sha256:f3690d9d', 'docker', 'image'),
      row('Dockerfile', 'registry.example.com:5000/team/base', 'latest', 'docker', 'image'),
      row('package-lock.json', 'forked', 'git+https://example.test/x.git#abc'),
      row('package-lock.json', 'n'.repeat(181), '1.0.0'),
      row('package-lock.json', ' padded', '1.0.0'),
      row('my app/package-lock.json', 'left-pad', '1.3.0'),
      row('my app/package-lock.json', 'other', '2.0.0'),
    ]);
    expect(built.bills.map((bill) => [bill.workspace, bill.components])).toEqual([['.', 1]]);
    expect(built).toMatchObject({ skippedComponents: 5, skippedWorkspaces: 1, tooLarge: 0 });
  });

  it('files no bill for a workspace over the intake limits, and says so', () => {
    const many = Array.from({ length: BILL_MAX_COMPONENTS + 1 }, (_, index) =>
      row('big/package-lock.json', `p${String(index)}`, '1.0.0')
    );
    const wide = Array.from({ length: 3000 }, (_, index) =>
      row(
        'wide/package-lock.json',
        `@some-long-scope-name/${'x'.repeat(100)}-${String(index)}`,
        '1.0.0'
      )
    );
    const fits = Array.from({ length: BILL_MAX_COMPONENTS }, (_, index) =>
      row('fits/package-lock.json', `p${String(index)}`, '1.0.0')
    );
    const built = billsOf([...many, ...wide, ...fits]);
    expect(built.bills.map((bill) => [bill.workspace, bill.components])).toEqual([
      ['fits', BILL_MAX_COMPONENTS],
    ]);
    expect(built.tooLarge).toBe(2);
    expect(Buffer.byteLength(built.bills[0]?.report ?? '')).toBeLessThanOrEqual(REPORT_BYTES);
    // Too large is not gone: the workspace is still named as present.
    expect(built.present).toEqual(['big', 'fits', 'wide']);
  });

  it('names every workspace that still holds components, with or without a bill', () => {
    const built = billsOf([
      row('package-lock.json', 'left-pad', '1.3.0'),
      // Every component of this folder is one intake refuses.
      row('img/Dockerfile', 'registry.example.com:5000/team/base', 'latest', 'docker', 'image'),
      // A runtime pin alone is not a component, so this folder holds none.
      row('tools/.nvmrc', 'node', '24', 'runtime', 'runtime'),
      row('my app/package-lock.json', 'left-pad', '1.3.0'),
    ]);
    expect(built.bills.map((bill) => bill.workspace)).toEqual(['.']);
    expect(built.present).toEqual(['.', 'img']);
  });
});

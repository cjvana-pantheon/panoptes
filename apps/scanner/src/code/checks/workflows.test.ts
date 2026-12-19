// The GitHub Actions workflow checks, one finding per workflow and check, with the lines: a
// third-party action not pinned to a full commit id; actions/checkout leaving its credentials in
// place in a job that later runs repository code with a write token; no top-level permissions, or
// write-all; and a download piped to a shell, or installed, with no checksum check in its step.

import { describe, expect, it } from 'vitest';
import { checkWorkflows } from './workflows.js';

async function check(files: Record<string, string>) {
  return checkWorkflows({
    paths: Object.keys(files),
    read: (file) => Promise.resolve(files[file]),
  });
}

const PINNED = 'actions/setup-node@39370e3970a6d050c480ffad4ff0ed4d3fdee5af # v4.1.0';

describe('workflow checks', () => {
  it('reports third-party actions not pinned to a full commit id, once per workflow', async () => {
    const found = await check({
      '.github/workflows/ci.yml': [
        'name: ci', // 1
        'on: [push]', // 2
        'permissions:', // 3
        '  contents: read', // 4
        'jobs:', // 5
        '  test:', // 6
        '    runs-on: ubuntu-latest', // 7
        '    steps:', // 8
        '      - uses: actions/checkout@v4', // 9
        `      - uses: ${PINNED}`, // 10
        '      - uses: pnpm/action-setup@v4', // 11
        '      - uses: someone/tool@main', // 12
        '      - uses: someone/tool@4b2a5c8d9e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b', // 13
        '      - uses: ./.github/actions/local', // 14
        '      - uses: docker://alpine:3.20', // 15
        '      - run: echo done', // 16
        '',
      ].join('\n'),
    });
    expect(found.map((hit) => [hit.check, hit.path, hit.line, hit.lines])).toEqual([
      ['workflow-action-unpinned', '.github/workflows/ci.yml', 11, [11, 12]],
    ]);
    expect(found[0]?.evidence).toMatchObject({
      actions: 'pnpm/action-setup@v4, someone/tool@main',
    });
    expect(found[0]?.anchor).toBe('workflow:.github/workflows/ci.yml');
  });

  it('reports checkout credentials left in place before repository code runs with a write token', async () => {
    const workflow = (persist: string, permissions: string) =>
      [
        'name: release', // 1
        'on: [push]', // 2
        'permissions:', // 3
        `  contents: ${permissions}`, // 4
        'jobs:', // 5
        '  build:', // 6
        '    runs-on: ubuntu-latest', // 7
        '    steps:', // 8
        `      - uses: ${PINNED.replace('setup-node', 'checkout')}`, // 9
        persist, // 10
        '      - run: pnpm install && pnpm build', // 11
        '',
      ].join('\n');
    const left = await check({
      '.github/workflows/release.yml': workflow('        with: { fetch-depth: 0 }', 'write'),
    });
    expect(left.map((hit) => [hit.check, hit.lines])).toEqual([
      ['workflow-checkout-credentials', [9]],
    ]);
    const removed = await check({
      '.github/workflows/release.yml': workflow(
        '        with: { persist-credentials: false }',
        'write'
      ),
    });
    expect(removed).toEqual([]);
    const readOnly = await check({
      '.github/workflows/release.yml': workflow('        with: { fetch-depth: 0 }', 'read'),
    });
    expect(readOnly).toEqual([]);
  });

  it('reports a workflow with no top-level permissions, or write-all anywhere', async () => {
    const found = await check({
      '.github/workflows/none.yml': [
        'name: none',
        'on: [push]',
        'jobs:',
        '  a:',
        '    runs-on: ubuntu-latest',
        '    permissions:',
        '      contents: read',
        '    steps:',
        '      - run: echo a',
        '',
      ].join('\n'),
      '.github/workflows/all.yml': [
        'name: all',
        'on: [push]',
        'permissions: read-all',
        'jobs:',
        '  a:',
        '    runs-on: ubuntu-latest',
        '    permissions: write-all',
        '    steps:',
        '      - run: echo a',
        '',
      ].join('\n'),
      '.github/workflows/good.yml': [
        'name: good',
        'on: [push]',
        'permissions: {}',
        'jobs:',
        '  a:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - run: echo a',
        '',
      ].join('\n'),
    });
    expect(found.map((hit) => [hit.check, hit.path, hit.lines])).toEqual([
      ['workflow-permissions', '.github/workflows/all.yml', [7]],
      ['workflow-permissions', '.github/workflows/none.yml', [1]],
    ]);
    expect(found.map((hit) => hit.evidence.problem)).toEqual([
      'write-all',
      'no top-level permissions',
    ]);
  });

  it('reports a download piped to a shell or installed with no checksum check in its step', async () => {
    const found = await check({
      '.github/workflows/tools.yml': [
        'name: tools', // 1
        'on: [push]', // 2
        'permissions:', // 3
        '  contents: read', // 4
        'jobs:', // 5
        '  a:', // 6
        '    runs-on: ubuntu-latest', // 7
        '    steps:', // 8
        '      - run: curl -fsSL https://example.com/install.sh | bash', // 9
        '      - name: binary', // 10
        '        run: |', // 11
        '          echo fetching', // 12
        '          curl -fsSLo tool.tgz https://example.com/tool.tgz', // 13
        '          tar xzf tool.tgz -C /usr/local/bin', // 14
        '      - name: checked', // 15
        '        run: |', // 16
        '          curl -fsSLo cli.tgz https://example.com/cli.tgz', // 17
        '          echo "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  cli.tgz" | sha256sum -c -', // 18
        '          tar xzf cli.tgz', // 19
        '      - run: curl -fsS https://example.com/health', // 20
        '',
      ].join('\n'),
    });
    expect(found.map((hit) => [hit.check, hit.lines])).toEqual([
      ['workflow-download-unverified', [9, 13]],
    ]);
  });

  it('reads no file outside .github/workflows, and skips a workflow it cannot parse', async () => {
    const found = await check({
      'docs/example.yml': 'jobs:\n  a:\n    steps:\n      - uses: someone/tool@main\n',
      '.github/workflows/broken.yml': 'jobs: [\n',
    });
    expect(found).toEqual([]);
  });

  it('reports pull_request_target with untrusted PR head checkout, and passes base checkout or pull_request', async () => {
    const found = await check({
      '.github/workflows/pr-label.yml': [
        'name: pr-label', // 1
        'on:', // 2
        '  pull_request_target:', // 3
        '    types: [opened, synchronize]', // 4
        'permissions:', // 5
        '  contents: read', // 6
        'jobs:', // 7
        '  check:', // 8
        '    runs-on: ubuntu-latest', // 9
        '    steps:', // 10
        `      - uses: ${PINNED.replace('setup-node', 'checkout')}`, // 11
        '        with:', // 12
        '          persist-credentials: false', // 13
        '          ref: ${{ github.event.pull_request.head.sha }}', // 14
        '',
      ].join('\n'),
      '.github/workflows/pr-head-ref.yml': [
        'name: pr-head-ref', // 1
        'on: [pull_request_target]', // 2
        'permissions:', // 3
        '  contents: read', // 4
        'jobs:', // 5
        '  check:', // 6
        '    runs-on: ubuntu-latest', // 7
        '    steps:', // 8
        `      - uses: ${PINNED.replace('setup-node', 'checkout')}`, // 9
        '        with:', // 10
        '          persist-credentials: false', // 11
        '          ref: ${{ github.head_ref }}', // 12
        '',
      ].join('\n'),
      '.github/workflows/pr-safe-base.yml': [
        'name: pr-safe-base',
        'on: pull_request_target',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  check:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        `      - uses: ${PINNED.replace('setup-node', 'checkout')}`,
        '        with:',
        '          persist-credentials: false',
        '          ref: ${{ github.base_ref }}',
        '',
      ].join('\n'),
      '.github/workflows/pr-normal.yml': [
        'name: pr-normal',
        'on: pull_request',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  check:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        `      - uses: ${PINNED.replace('setup-node', 'checkout')}`,
        '        with:',
        '          ref: ${{ github.event.pull_request.head.sha }}',
        '',
      ].join('\n'),
      '.github/workflows/pr-fork-repo.yml': [
        'name: pr-fork-repo', // 1
        'on: pull_request_target', // 2
        'permissions:', // 3
        '  contents: read', // 4
        'jobs:', // 5
        '  check:', // 6
        '    runs-on: ubuntu-latest', // 7
        '    steps:', // 8
        `      - uses: ${PINNED.replace('setup-node', 'checkout')}`, // 9
        '        with:', // 10
        '          persist-credentials: false', // 11
        '          repository: ${{ github.event.pull_request.head.repo.full_name }}', // 12
        '',
      ].join('\n'),
      '.github/workflows/pr-merge-sha.yml': [
        'name: pr-merge-sha', // 1
        'on: pull_request_target', // 2
        'permissions:', // 3
        '  contents: read', // 4
        'jobs:', // 5
        '  check:', // 6
        '    runs-on: ubuntu-latest', // 7
        '    steps:', // 8
        `      - uses: ${PINNED.replace('setup-node', 'checkout')}`, // 9
        '        with:', // 10
        '          persist-credentials: false', // 11
        '          ref: ${{ github.event.pull_request.merge_commit_sha }}', // 12
        '',
      ].join('\n'),
    });
    expect(found.map((hit) => [hit.check, hit.path, hit.lines])).toEqual([
      ['workflow-prt-untrusted-checkout', '.github/workflows/pr-fork-repo.yml', [12]],
      ['workflow-prt-untrusted-checkout', '.github/workflows/pr-head-ref.yml', [12]],
      ['workflow-prt-untrusted-checkout', '.github/workflows/pr-label.yml', [14]],
      ['workflow-prt-untrusted-checkout', '.github/workflows/pr-merge-sha.yml', [12]],
    ]);
  });

  it('reports reusable workflow calls with secrets: inherit and passes explicit secrets', async () => {
    const found = await check({
      '.github/workflows/caller.yml': [
        'name: caller', // 1
        'on: [push]', // 2
        'permissions:', // 3
        '  contents: read', // 4
        'jobs:', // 5
        '  reused:', // 6
        '    uses: ./.github/workflows/sub.yml', // 7
        '    secrets: inherit', // 8
        '  safe:', // 9
        '    uses: ./.github/workflows/sub.yml', // 10
        '    secrets:', // 11
        '      token: ${{ secrets.DEPLOY_TOKEN }}', // 12
        '',
      ].join('\n'),
    });
    expect(found.map((hit) => [hit.check, hit.lines])).toEqual([['workflow-secrets-inherit', [8]]]);
  });

  it('reports top-level id-token: write and passes job-scoped id-token: write', async () => {
    const found = await check({
      '.github/workflows/oidc-top.yml': [
        'name: oidc-top', // 1
        'on: [push]', // 2
        'permissions:', // 3
        '  contents: read', // 4
        '  id-token: write', // 5
        'jobs:', // 6
        '  a:', // 7
        '    runs-on: ubuntu-latest', // 8
        '    steps:', // 9
        '      - run: echo ok', // 10
        '',
      ].join('\n'),
      '.github/workflows/oidc-job.yml': [
        'name: oidc-job',
        'on: [push]',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  a:',
        '    runs-on: ubuntu-latest',
        '    permissions:',
        '      id-token: write',
        '    steps:',
        '      - run: echo ok',
        '',
      ].join('\n'),
    });
    expect(found.map((hit) => [hit.check, hit.path, hit.lines])).toEqual([
      ['workflow-oidc-overscoped', '.github/workflows/oidc-top.yml', [5]],
    ]);
  });

  it('reports any unpinned action including actions/* and github/* in release/deploy/desktop workflows', async () => {
    const found = await check({
      '.github/workflows/acme-studio-release.yml': [
        'name: desktop release', // 1
        'on: [workflow_dispatch]', // 2
        'permissions:', // 3
        '  contents: read', // 4
        'jobs:', // 5
        '  release:', // 6
        '    runs-on: ubuntu-latest', // 7
        '    steps:', // 8
        '      - uses: actions/checkout@v4', // 9
        '        with:', // 10
        '          persist-credentials: false', // 11
        '      - uses: github/codeql-action/upload-sarif@v3', // 12
        `      - uses: ${PINNED}`, // 13
        '      - uses: ./.github/actions/local', // 14
        '',
      ].join('\n'),
      '.github/workflows/deploy-safe.yml': [
        'name: deploy safe',
        'on: [workflow_dispatch]',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  deploy:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        `      - uses: ${PINNED.replace('setup-node', 'checkout')}`,
        '        with:',
        '          persist-credentials: false',
        `      - uses: ${PINNED}`,
        '',
      ].join('\n'),
    });
    expect(found.map((hit) => [hit.check, hit.path, hit.lines])).toEqual([
      ['workflow-release-action-unpinned', '.github/workflows/acme-studio-release.yml', [9, 12]],
    ]);
    expect(found[0]?.evidence).toMatchObject({
      actions: 'actions/checkout@v4, github/codeql-action/upload-sarif@v3',
    });
  });
});

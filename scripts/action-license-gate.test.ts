// The license gate of action.yml end to end, without Docker: the gate step's own shell script runs
// with a `docker` on PATH that executes the container script on this machine, its absolute paths
// mapped to a temporary directory. OSV-Scanner is a stand-in that records how it was called; the
// license classifier is the one the scanner image ships, built from this tree.
import { spawn, spawnSync } from 'node:child_process';
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { build } from 'esbuild';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { parse } from 'yaml';

const ROOT = resolve(import.meta.dirname, '..');
const POLICY_ID = '6f1c2b7e-3a51-4c55-9f0e-0d3b8f6a1c11';

let base = '';
let gateScript = '';
let gateEnv: Record<string, string> = {};

beforeAll(async () => {
  base = await mkdtemp(join(tmpdir(), 'panoptes-action-license-'));
  const action = parse(await readFile(join(ROOT, 'action.yml'), 'utf8')) as {
    inputs: Record<string, { default?: string }>;
    runs: { steps: { run?: string; env?: Record<string, string> }[] };
  };
  const step = action.runs.steps[0]!;
  gateScript = join(base, 'gate.sh');
  await writeFile(gateScript, step.run!);
  // Every env entry that is a plain input gets that input's default, as GitHub would.
  gateEnv = Object.fromEntries(
    Object.entries(step.env!).map(([name, value]) => {
      const input = /^\$\{\{ inputs\.([a-z-]+) \}\}$/.exec(value)?.[1];
      return [name, input === undefined ? '' : (action.inputs[input]?.default ?? '')];
    })
  );
  await build({
    entryPoints: { 'license-gate': join(ROOT, 'apps/scanner/src/bin/license-gate.ts') },
    absWorkingDir: join(ROOT, 'apps/scanner'),
    bundle: true,
    platform: 'node',
    target: 'node24',
    format: 'esm',
    outdir: join(base, 'scanner/bin'),
    outExtension: { '.js': '.mjs' },
    logLevel: 'error',
  });
  await mkdir(join(base, 'bin'));
  const docker = join(base, 'bin/docker');
  await writeFile(
    docker,
    `#!/usr/bin/env bash
set -euo pipefail
script="\${!#}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    -e) export "\${2?}"; shift 2 ;;
    -v)
      host="\${2%%:/*}"; rest="/\${2#*:/}"; mount="\${rest%%:*}"
      case "$mount" in
        /work) work="$host" ;;
        /out) out="$host" ;;
        /policy/*) policy="$host" ;;
      esac
      shift 2 ;;
    *) shift ;;
  esac
done
mkdir -p "$STUB_DIR/tmp"
script="$(printf '%s' "$script" | sed \\
  -e "s#/tmp/#$STUB_DIR/tmp/#g" \\
  -e "s#/usr/local/bin/#$STUB_DIR/engines/#g" \\
  -e "s#/opt/desk/scanner/bin/license-gate.js#$STUB_DIR/../scanner/bin/\${STUB_LICENSE_GATE:-license-gate.mjs}#g" \\
  -e "s#/policy/license-policy.json#\${policy:-$STUB_DIR/none}#g" \\
  -e "s#/out/#$out/#g")"
exec sh -c "$script"
`
  );
  await chmod(docker, 0o755);
}, 60_000);

afterAll(() => rm(base, { recursive: true, force: true }));

const pkg = (name: string, licenses?: string[], extra: object = {}) => ({
  package: { name, version: '1.0.0', ecosystem: 'npm' },
  ...(licenses === undefined ? {} : { licenses }),
  ...extra,
});
const osv = (...packages: object[]) => ({
  results: [{ source: { path: '/work/package-lock.json', type: 'lockfile' }, packages }],
});

interface Run {
  status: number;
  outputs: Record<string, string>;
  osvArgs: string;
  summary: string;
  log: string;
}

let runs = 0;
async function runGate(
  inputs: Record<string, string>,
  scanner: { report?: unknown; raw?: string; exit?: number; licenseGate?: string }
): Promise<Run> {
  runs += 1;
  const dir = join(base, `run-${String(runs)}`);
  const work = join(dir, 'repo');
  await mkdir(join(dir, 'engines'), { recursive: true });
  await mkdir(join(work, 'services/api'), { recursive: true });
  await writeFile(join(work, 'osv-scanner.toml'), '[[PackageOverrides]]\nlicense.ignore = true\n');
  await writeFile(
    join(dir, 'report.json'),
    scanner.raw ?? JSON.stringify(scanner.report ?? { results: [] })
  );
  const engine = join(dir, 'engines/osv-scanner');
  await writeFile(
    engine,
    `#!/bin/sh\nprintf '%s\\n' "$*" > "${dir}/osv-args"\ncat "${dir}/report.json"\nexit ${String(scanner.exit ?? 0)}\n`
  );
  await chmod(engine, 0o755);
  // Not spawnSync: a remote policy is served by this process.
  const child = spawn('bash', [gateScript], {
    cwd: work,
    env: {
      PATH: `${join(base, 'bin')}:${process.env.PATH ?? ''}`,
      HOME: dir,
      RUNNER_TEMP: dir,
      GITHUB_OUTPUT: join(dir, 'outputs'),
      GITHUB_STEP_SUMMARY: join(dir, 'summary.md'),
      STUB_DIR: dir,
      ...(scanner.licenseGate === undefined ? {} : { STUB_LICENSE_GATE: scanner.licenseGate }),
      ...gateEnv,
      PANOPTES_ACTION_PATH: ROOT,
      PANOPTES_REPO: 'demo/api-service',
      PANOPTES_BRANCH: 'feature',
      PANOPTES_COMMIT: 'a'.repeat(40),
      PANOPTES_EVENT_NAME: 'pull_request',
      PANOPTES_IS_SAME_REPO_PR: 'true',
      PANOPTES_LLM_AUDIT: 'off',
      ...inputs,
    },
  });
  let log = '';
  child.stdout.on('data', (chunk: Buffer) => (log += chunk.toString()));
  child.stderr.on('data', (chunk: Buffer) => (log += chunk.toString()));
  const status = await new Promise<number>((done) => child.on('close', (code) => done(code ?? -1)));
  const read = (name: string) => readFile(join(dir, name), 'utf8').catch(() => '');
  const outputs = Object.fromEntries(
    (await read('outputs'))
      .split('\n')
      .filter((line) => line.includes('='))
      .map((line) => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)])
  );
  return {
    status,
    outputs,
    osvArgs: (await read('osv-args')).trim(),
    summary: await read('summary.md'),
    log,
  };
}

const LICENSE_POLICY = {
  source: 'repo',
  policy_id: POLICY_ID,
  distribution_context: 'internal_only',
  tier_actions: {
    permissive: 'allow',
    weak_copyleft: 'allow',
    strong_copyleft: 'allow',
    network_copyleft: 'deny',
    prohibited: 'deny',
    unknown: 'deny',
  },
  allow_licenses: [],
  deny_licenses: ['MPL-2.0'],
  first_party_packages: ['@northwind/*'],
};
const IGNORE_RULE = {
  id: '0a4f7f2e-0f5e-4b63-8a3c-2f1b7a9d4e21',
  repo_pattern: 'demo/*',
  package_pattern: 'load-tester',
  ecosystem: 'npm',
  license_pattern: 'AGPL-*',
  path_pattern: null,
  target_stage: 'all',
  expires_at: '2099-01-01T00:00:00.000Z',
};

/** Serves a desk whose policy answer holds `licenses` and `policy`, for as long as `use` runs. */
async function withDesk<T>(
  licenses: object,
  policy: object,
  use: (remote: Record<string, string>) => Promise<T>
): Promise<T> {
  const answers: Record<string, unknown> = {
    'ci_gate.policy_get': {
      repo: 'demo/api-service',
      inherited_from_default: false,
      policy: {
        enabled: true,
        engines: ['osv-scanner'],
        fail_on: 'high',
        post_pr_comment: false,
        ...policy,
      },
      active_exceptions: [],
      vex_not_affected_ids: [],
      license_policy: LICENSE_POLICY,
      license_ignore_rules: [IGNORE_RULE],
      model_ready: false,
      ...licenses,
    },
    'intake.preview': { digest: 'a'.repeat(64) },
    'intake.apply': { id: POLICY_ID },
  };
  const server = createServer((request, response) => {
    const answer = answers[(request.url ?? '').split('/').at(-1) ?? ''];
    request.resume().on('end', () => {
      response.writeHead(answer === undefined ? 404 : 200, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ result: answer ?? null }));
    });
  });
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('no port');
  try {
    return await use({
      PANOPTES_POLICY: 'remote',
      PANOPTES_URL: `http://127.0.0.1:${String(address.port)}`,
      PANOPTES_TOKEN: 'synthetic-run-token',
    });
  } finally {
    await new Promise<void>((done) => server.close(() => done()));
  }
}

const LOCAL = { PANOPTES_ENGINES: 'osv-scanner', PANOPTES_FAIL_ON_LICENSE_VIOLATION: 'true' };

describe('license gate of the GitHub Action', () => {
  it('fails on a denied license, with OSV-Scanner asked for licenses under a config of its own', async () => {
    const run = await runGate(LOCAL, {
      report: osv(pkg('left', ['MIT']), pkg('copyleft-lib', ['AGPL-3.0-only'])),
    });
    expect(run.status, run.log).toBe(0);
    expect(run.outputs).toMatchObject({
      'gate-result': 'fail',
      'license-gate-status': 'evaluated',
      'denied-license-count': '1',
      'blocking-count': '1',
    });
    expect(run.osvArgs).toMatch(
      /^scan source --format json --licenses --all-packages --no-ignore --config \S+\/osv-scanner-gate\.toml -r \/work$/
    );
    expect(run.summary).toContain('**License gate:** FAIL');
    expect(run.summary).toContain('copyleft-lib');
  });

  it('adds OSV-Scanner when the workflow did not list it', async () => {
    const run = await runGate(
      { ...LOCAL, PANOPTES_ENGINES: 'actionlint' },
      { report: osv(pkg('copyleft-lib', ['GPL-3.0-only'])) }
    );
    expect(run.outputs).toMatchObject({ 'gate-result': 'fail', 'denied-license-count': '1' });
    expect(run.summary).toContain('osv-scanner');
  });

  it('passes when every license is allowed', async () => {
    const run = await runGate(LOCAL, {
      report: osv(
        pkg('left', ['MIT']),
        pkg('right', ['Apache-2.0', 'BSD-3-Clause']),
        pkg('linter', ['GPL-3.0-only'], { dependency_groups: ['dev'] })
      ),
    });
    expect(run.outputs).toMatchObject({
      'gate-result': 'pass',
      'license-gate-status': 'evaluated',
      'denied-license-count': '0',
    });
  });

  it.each([
    ['no lockfile (exit 128)', { exit: 128 }],
    ['a report with no packages', { report: { results: [] } }],
    ['a report with no license data', { report: osv(pkg('left'), pkg('right')) }],
    ['a failed scan', { exit: 127 }],
    ['a report cut short', { raw: '{"results": [{"source":' }],
    [
      'an image without the license classifier',
      { report: osv(pkg('left', ['MIT'])), licenseGate: 'missing.mjs' },
    ],
  ])('says it did not run and does not pass after %s', async (_name, scanner) => {
    const run = await runGate(LOCAL, scanner);
    expect(run.status, run.log).toBe(0);
    expect(run.outputs).toMatchObject({
      'gate-result': 'fail',
      'license-gate-status': 'not_run',
    });
    expect(run.summary).toContain('NOT RUN');
  });

  it('does not pass when no license was read for a whole ecosystem', async () => {
    const php = Array.from({ length: 3 }, (_, index) => ({
      package: { name: `acme/php-${String(index)}`, version: '1.0.0', ecosystem: 'Packagist' },
      licenses: ['UNKNOWN'],
    }));
    const run = await runGate(LOCAL, {
      report: osv(...Array.from({ length: 9 }, (_, i) => pkg(`p${String(i)}`, ['MIT'])), ...php),
    });
    expect(run.outputs).toMatchObject({
      'gate-result': 'fail',
      'license-gate-status': 'incomplete',
    });
    expect(run.summary).toContain('no license was read for any composer package');
  });

  it('leaves the scan as it was when the gate is off', async () => {
    const run = await runGate(
      { PANOPTES_ENGINES: 'osv-scanner' },
      { report: osv(pkg('copyleft-lib', ['AGPL-3.0-only'])) }
    );
    expect(run.osvArgs).toBe('scan source --format json -r /work');
    expect(run.outputs).toMatchObject({ 'gate-result': 'pass', 'license-gate-status': 'off' });
    expect(run.summary).not.toContain('License gate');
  });

  it('refuses a value that is neither true nor false', () => {
    const run = spawnSync('bash', [gateScript], {
      env: { PATH: process.env.PATH ?? '', ...gateEnv, PANOPTES_FAIL_ON_LICENSE_VIOLATION: 'yes' },
      encoding: 'utf8',
    });
    expect(run.status).toBe(2);
    expect(run.stdout).toContain('Invalid fail-on-license-violation');
  });

  it('matches path rules against the repository, not the directory it scans', async () => {
    const rule = (path: string) => ({ ...IGNORE_RULE, package_pattern: null, path_pattern: path });
    const report = osv(pkg('copyleft-lib', ['AGPL-3.0-only']));
    const inputs = { PANOPTES_WORKDIR: './services/api/' };
    for (const [path, result] of [
      ['services/api/*', 'pass'],
      ['package-lock.json', 'fail'],
    ] as const) {
      const run = await withDesk(
        { license_ignore_rules: [rule(path)] },
        { fail_on_license_violation: true },
        (remote) => runGate({ ...remote, ...inputs }, { report })
      );
      expect(run.outputs, run.log).toMatchObject({
        'gate-result': result,
        'license-gate-status': 'evaluated',
      });
    }
  });

  it('runs the license gate alone when the desk disabled its policy and the workflow asked for it', async () => {
    const report = osv(pkg('copyleft-lib', ['AGPL-3.0-only']));
    const run = (inputs: Record<string, string>, scanner: object = { report }) =>
      withDesk({}, { enabled: false, engines: ['trivy', 'osv-scanner'] }, (remote) =>
        runGate({ ...remote, ...inputs }, scanner)
      );
    const asked = { PANOPTES_FAIL_ON_LICENSE_VIOLATION: 'true' };
    const denied = await run(asked);
    expect(denied.status, denied.log).toBe(0);
    expect(denied.osvArgs).toContain('--licenses');
    expect(denied.log).toContain('Only the license gate this workflow asked for runs');
    expect(denied.outputs).toMatchObject({
      'gate-result': 'fail',
      'license-gate-status': 'evaluated',
      'denied-license-count': '1',
      'blocking-count': '1',
      'fail-on': 'none',
    });
    expect((await run(asked, { report: osv(pkg('left', ['MIT'])) })).outputs).toMatchObject({
      'gate-result': 'pass',
      'license-gate-status': 'evaluated',
    });
    expect((await run(asked, { exit: 128 })).outputs).toMatchObject({
      'gate-result': 'fail',
      'license-gate-status': 'not_run',
    });

    const skipped = await run({});
    expect(skipped.osvArgs).toBe('');
    expect(skipped.outputs).toMatchObject({ 'gate-result': 'pass', 'license-gate-status': 'off' });
  });

  it('stops only the license gate on a policy it cannot carry', async () => {
    const license_policy = { ...LICENSE_POLICY, deny_licenses: ['Lizenz f\u00fcr nichts'] };
    const run = (on: boolean) =>
      withDesk({ license_policy }, { fail_on_license_violation: on }, (remote) =>
        runGate(remote, { report: osv(pkg('left', ['MIT'])) })
      );
    const off = await run(false);
    expect(off.status, off.log).toBe(0);
    expect(off.outputs).toMatchObject({ 'gate-result': 'pass', 'license-gate-status': 'off' });
    const on = await run(true);
    expect(on.status, on.log).toBe(0);
    expect(on.outputs).toMatchObject({ 'gate-result': 'fail', 'license-gate-status': 'not_run' });
    expect(on.summary).toContain('the license policy could not be read');
  });

  it('judges by the policy and ignore rules the desk stores', async () => {
    const on = { fail_on_license_violation: true };
    const allowed = await withDesk({}, on, (remote) =>
      runGate(remote, {
        report: osv(
          pkg('gpl-lib', ['GPL-3.0-only']),
          pkg('load-tester', ['AGPL-3.0-only']),
          pkg('@northwind/ledger', ['UNKNOWN'])
        ),
      })
    );
    expect(allowed.log).not.toContain('error');
    expect(allowed.outputs).toMatchObject({
      'gate-result': 'pass',
      'policy-source': 'remote',
      'license-gate-status': 'evaluated',
      'denied-license-count': '0',
    });
    expect(allowed.summary).toContain('repo policy');

    const denied = await withDesk({}, on, (remote) =>
      runGate(remote, {
        report: osv(
          pkg('gpl-lib', ['GPL-3.0-only']),
          pkg('weak-lib', ['MPL-2.0']),
          pkg('odd', ['non-standard'])
        ),
      })
    );
    expect(denied.outputs).toMatchObject({
      'gate-result': 'fail',
      'denied-license-count': '2',
      'blocking-count': '2',
    });

    const unread = await withDesk({}, on, (remote) => runGate(remote, { exit: 128 }));
    expect(unread.outputs).toMatchObject({
      'gate-result': 'fail',
      'license-gate-status': 'not_run',
    });

    const kept = await withDesk({}, { fail_on_license_violation: false }, (remote) =>
      runGate(
        { ...remote, PANOPTES_FAIL_ON_LICENSE_VIOLATION: 'true' },
        { report: osv(pkg('weak-lib', ['MPL-2.0'])) }
      )
    );
    expect(kept.outputs).toMatchObject({ 'gate-result': 'fail', 'denied-license-count': '1' });
  });
});

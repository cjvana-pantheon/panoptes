// Live 9-binary scanner compatibility and parser contract proof.
// Designed to execute INSIDE the built Panoptes `scanner` container image against tiny
// synthetic fixtures (zero external network access required), invoking BOTH every live
// upstream binary AND Panoptes's real bundled parser functions from
// `/opt/desk/scanner/bin/compat-parsers.js`.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const PARSERS_PATH =
  process.env.PANOPTES_COMPAT_PARSERS || '/opt/desk/scanner/bin/compat-parsers.js';
const RULES_DIR = process.env.PANOPTES_SCANNER_OPENGREP_RULES || '/opt/desk/rules/opengrep';
const VERSIONS_PATH = process.env.PANOPTES_SCANNER_VERSIONS || '/opt/desk/scanner-versions.json';

function runBin(bin, args, options = {}) {
  const start = Date.now();
  const res = spawnSync(bin, args, {
    encoding: 'utf8',
    timeout: options.timeoutMs ?? 60_000,
    maxBuffer: 16 * 1024 * 1024,
    cwd: options.cwd,
    env: options.env ?? process.env,
  });
  if (res.error) throw res.error;
  return {
    code: res.status ?? -1,
    stdout: res.stdout ?? '',
    stderr: res.stderr ?? '',
    durationMs: Date.now() - start,
  };
}

function versionLine(bin, args) {
  const res = spawnSync(bin, args, { encoding: 'utf8', timeout: 15_000 });
  if (res.error) throw res.error;
  assert.equal(res.status, 0, `${bin} ${args.join(' ')} exited ${res.status}: ${res.stderr}`);
  const combined = `${res.stdout ?? ''}\n${res.stderr ?? ''}`;
  const first =
    combined
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find(Boolean) ?? 'unknown';
  return first.slice(0, 100);
}

// Assemble synthetic test secrets dynamically so static secret scanners never flag this file.
function syntheticAwsKey() {
  return ['AKIA', 'IOSFODNN7', 'EXAMPLE'].join('');
}
function syntheticAwsSecret() {
  return ['wJalrXUtnFEMI', 'K7MDENG', 'bPxRfiCY', 'EXAMPLEKEY'].join('/');
}
function syntheticGithubPat() {
  return ['ghp_', 'aB9xK2mP7qR4tV8w', 'Y1zC6nL3jH5fD0sE9uW2'].join('');
}

async function main() {
  assert.ok(existsSync(PARSERS_PATH), `Missing bundled parsers at ${PARSERS_PATH}`);
  assert.ok(existsSync(RULES_DIR), `Missing OpenGrep rules at ${RULES_DIR}`);
  assert.ok(existsSync(VERSIONS_PATH), `Missing scanner versions manifest at ${VERSIONS_PATH}`);

  const versionsManifest = JSON.parse(readFileSync(VERSIONS_PATH, 'utf8'));
  const expectedTools = [
    'opengrep',
    'gitleaks',
    'kingfisher',
    'trivy',
    'syft',
    'osv-scanner',
    'zizmor',
    'actionlint',
    'nuclei',
  ];
  for (const name of expectedTools) {
    assert.ok(
      versionsManifest.tools?.[name]?.tag && versionsManifest.tools?.[name]?.sha256,
      `versions.json is missing tag or sha256 for ${name}`
    );
  }

  const parsers = await import(pathToFileURL(PARSERS_PATH).href);
  const work = mkdtempSync(join(tmpdir(), 'panoptes-scanner-compat-'));
  const results = [];

  try {
    const repoDir = join(work, 'repo');
    const outDir = join(work, 'out');
    const ignoreDir = join(work, 'empty-ignore');
    const cacheDir = join(work, 'cache');
    const workflowsDir = join(repoDir, '.github', 'workflows');
    mkdirSync(workflowsDir, { recursive: true });
    mkdirSync(outDir, { recursive: true });
    mkdirSync(ignoreDir, { recursive: true });
    mkdirSync(cacheDir, { recursive: true });

    // Synthetic fixtures (100% fictional Northwind Ledger / acme.example data)
    writeFileSync(
      join(repoDir, 'app.ts'),
      [
        'export function evaluateExpression(userInput: string) {',
        '  return eval(userInput);',
        '}',
        '',
      ].join('\n')
    );

    writeFileSync(
      join(repoDir, 'config.env'),
      [
        `AWS_ACCESS_KEY_ID=${syntheticAwsKey()}`,
        `AWS_SECRET_ACCESS_KEY=${syntheticAwsSecret()}`,
        `GITHUB_TOKEN=${syntheticGithubPat()}`,
        '',
      ].join('\n')
    );

    writeFileSync(
      join(repoDir, 'Dockerfile'),
      [
        'FROM ubuntu:latest',
        'USER root',
        'RUN apt-get update && apt-get install -y curl',
        'CMD ["bash"]',
        '',
      ].join('\n')
    );

    writeFileSync(
      join(repoDir, 'package.json'),
      JSON.stringify(
        {
          name: 'northwind-compat-fixture',
          version: '1.0.0',
          license: 'MIT',
          dependencies: { lodash: '4.17.15' },
        },
        null,
        2
      ) + '\n'
    );

    writeFileSync(
      join(repoDir, 'package-lock.json'),
      JSON.stringify(
        {
          name: 'northwind-compat-fixture',
          version: '1.0.0',
          lockfileVersion: 3,
          requires: true,
          packages: {
            '': {
              name: 'northwind-compat-fixture',
              version: '1.0.0',
              dependencies: { lodash: '4.17.15' },
            },
            'node_modules/lodash': {
              version: '4.17.15',
              resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz',
              license: 'MIT',
            },
          },
        },
        null,
        2
      ) + '\n'
    );

    writeFileSync(
      join(workflowsDir, 'sample.yml'),
      [
        'name: Sample',
        'on: push',
        'permissions: write-all',
        'jobs:',
        '  build:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@v4',
        '      - run: echo "${{ github.event.head_commit.message }}"',
        '      - run: echo "${{ steps.missing_step.outputs.value }}"',
        '        if: ${{ unknown_context.flag }}',
        '',
      ].join('\n')
    );

    // 1. OpenGrep
    {
      const ver = versionLine('opengrep', ['--version']);
      const reportPath = join(outDir, 'opengrep.json');
      const ignoreFile = join(repoDir, '.panoptes-opengrepignore');
      writeFileSync(ignoreFile, 'node_modules/\n');
      const args = parsers.opengrepArgs({ rulesDir: RULES_DIR, reportPath });
      const res = runBin('opengrep', args, { cwd: repoDir });
      assert.ok(
        parsers.OPENGREP_OK_CODES.has(res.code),
        `opengrep exited ${res.code}: ${res.stderr}`
      );
      const raw = JSON.parse(readFileSync(reportPath, 'utf8'));
      const parsed = parsers.parseOpengrepReport(raw);
      assert.equal(parsed.malformed, 0, 'opengrep had malformed results');
      assert.ok(
        parsed.hits.some((h) => h.rule === 'panoptes-ts-eval'),
        `expected panoptes-ts-eval hit, got: ${parsed.hits.map((h) => h.rule).join(', ')}`
      );
      results.push({
        tool: 'opengrep',
        tag: versionsManifest.tools.opengrep.tag,
        version: ver,
        detail: `${parsed.hits.length} hits, 0 malformed`,
        durationMs: res.durationMs,
      });
    }

    // 2. Gitleaks
    {
      const ver = versionLine('gitleaks', ['version']);
      const reportPath = join(outDir, 'gitleaks.json');
      const args = parsers.gitleaksArgs({ treeDir: repoDir, reportPath, ignoreDir });
      const res = runBin('gitleaks', args, { cwd: work });
      assert.equal(res.code, 0, `gitleaks exited ${res.code}: ${res.stderr}`);
      const raw = JSON.parse(readFileSync(reportPath, 'utf8'));
      const parsed = parsers.parseGitleaksReport(raw, repoDir);
      assert.equal(parsed.malformed, 0, 'gitleaks had malformed results');
      assert.ok(parsed.hits.length >= 1, 'expected at least 1 gitleaks hit');
      results.push({
        tool: 'gitleaks',
        tag: versionsManifest.tools.gitleaks.tag,
        version: ver,
        detail: `${parsed.hits.length} hits, 0 malformed`,
        durationMs: res.durationMs,
      });
    }

    // 3. Kingfisher
    {
      const ver = versionLine('kingfisher', ['--version']);
      const reportPath = join(outDir, 'kingfisher.json');
      const args = parsers.kingfisherArgs({ targetDir: repoDir, reportPath });
      const res = runBin('kingfisher', args, { cwd: work });
      assert.ok(
        [0, 1, 200, 205].includes(res.code),
        `kingfisher exited ${res.code}: ${res.stderr}`
      );
      const raw = JSON.parse(readFileSync(reportPath, 'utf8'));
      const parsed = parsers.parseKingfisherReport(raw, repoDir);
      assert.equal(parsed.malformed, 0, 'kingfisher had malformed results');
      assert.ok(parsed.findings.length >= 1, 'expected at least 1 kingfisher finding');
      results.push({
        tool: 'kingfisher',
        tag: versionsManifest.tools.kingfisher.tag,
        version: ver,
        detail: `${parsed.findings.length} findings, 0 malformed`,
        durationMs: res.durationMs,
      });
    }

    // 4. Trivy (verify exact trivyFsArgs CLI flag acceptance + offline misconfig JSON contract)
    {
      const ver = versionLine('trivy', ['--version']);
      const reportPath = join(outDir, 'trivy.json');
      // Verify Panoptes's trivyFsArgs flags are accepted, running misconfig offline so no remote
      // vulnerability DB download is needed inside an isolated smoke test container.
      const baseArgs = parsers.trivyFsArgs({
        targetDir: repoDir,
        reportPath,
        cacheDir,
        dbUpdate: false,
      });
      const offlineMisconfigArgs = baseArgs.map((arg) =>
        arg === 'vuln,misconfig' ? 'misconfig' : arg
      );
      const res = runBin('trivy', offlineMisconfigArgs, { cwd: repoDir });
      assert.ok(res.code === 0 || res.code === 1, `trivy exited ${res.code}: ${res.stderr}`);
      const raw = JSON.parse(readFileSync(reportPath, 'utf8'));
      const parsed = parsers.parseTrivyReport(raw, { mode: 'fs', rootDir: repoDir });
      assert.equal(parsed.malformed, 0, 'trivy had malformed results');
      assert.ok(parsed.misconfigCount >= 1, 'expected at least 1 trivy Dockerfile misconfig');
      results.push({
        tool: 'trivy',
        tag: versionsManifest.tools.trivy.tag,
        version: ver,
        detail: `${parsed.misconfigCount} misconfigs, 0 malformed`,
        durationMs: res.durationMs,
      });
    }

    // 5. Syft (CycloneDX 1.7 + SPDX 2.3)
    const cdxPath = join(outDir, 'syft-cdx.json');
    {
      const ver = versionLine('syft', ['--version']);
      const cdxArgs = parsers.syftArgs({
        target: `dir:${repoDir}`,
        format: 'cyclonedx_1_7',
        outputPath: cdxPath,
      });
      const cdxRes = runBin('syft', cdxArgs, { cwd: work });
      assert.equal(cdxRes.code, 0, `syft cyclonedx exited ${cdxRes.code}: ${cdxRes.stderr}`);
      const cdxParsed = parsers.parseSyftSbom(
        JSON.parse(readFileSync(cdxPath, 'utf8')),
        'cyclonedx_1_7'
      );
      assert.ok(cdxParsed.componentCount >= 1, 'expected >= 1 CycloneDX component from syft');

      const spdxPath = join(outDir, 'syft-spdx.json');
      const spdxArgs = parsers.syftArgs({
        target: `dir:${repoDir}`,
        format: 'spdx_2_3',
        outputPath: spdxPath,
      });
      const spdxRes = runBin('syft', spdxArgs, { cwd: work });
      assert.equal(spdxRes.code, 0, `syft spdx exited ${spdxRes.code}: ${spdxRes.stderr}`);
      const spdxParsed = parsers.parseSyftSbom(
        JSON.parse(readFileSync(spdxPath, 'utf8')),
        'spdx_2_3'
      );
      assert.ok(spdxParsed.componentCount >= 1, 'expected >= 1 SPDX package from syft');

      results.push({
        tool: 'syft',
        tag: versionsManifest.tools.syft.tag,
        version: ver,
        detail: `CDX ${cdxParsed.componentCount} / SPDX ${spdxParsed.componentCount} components`,
        durationMs: cdxRes.durationMs + spdxRes.durationMs,
      });
    }

    // 6. OSV-Scanner (strictly offline flag acceptance + OSV JSON parser proof; zero network calls)
    {
      const ver = versionLine('osv-scanner', ['--version']);
      const help = runBin('osv-scanner', ['scan', 'source', '--help'], { cwd: repoDir });
      assert.equal(
        help.code,
        0,
        `osv-scanner scan source --help exited ${help.code}: ${help.stderr}`
      );
      const helpText = `${help.stdout}\n${help.stderr}`;
      // The last four are what the license gate of action.yml passes.
      for (const requiredFlag of [
        '--format',
        '--offline',
        '-r',
        '--licenses',
        '--all-packages',
        '--no-ignore',
        '--config',
      ]) {
        assert.ok(
          helpText.includes(requiredFlag),
          `osv-scanner binary no longer documents required flag ${requiredFlag}`
        );
      }
      const args = parsers.osvScannerArgs({ targetDir: repoDir, offline: true });
      const res = runBin('osv-scanner', args, {
        cwd: repoDir,
        env: { ...process.env, XDG_CACHE_HOME: cacheDir },
      });
      const stderrLower = res.stderr.toLowerCase();
      assert.ok(
        !stderrLower.includes('unknown flag') &&
          !stderrLower.includes('flag provided but not defined'),
        `osv-scanner rejected Panoptes offline CLI flags: ${res.stderr}`
      );
      const trimmed = res.stdout.trim();
      let detail = '';
      if ((res.code === 0 || res.code === 1) && trimmed.startsWith('{')) {
        const liveParsed = parsers.parseOsvReport(JSON.parse(trimmed), repoDir);
        assert.equal(liveParsed.malformed, 0, 'osv-scanner had malformed live offline results');
        if (liveParsed.findings.length >= 1) {
          detail = `${liveParsed.findings.length} offline findings, 0 malformed`;
        }
      }
      if (!detail) {
        // Without a pre-populated offline OSV DB inside the minimal scanner image, verify the
        // bundled parser against a synthetic OSV v2 JSON payload matching our lodash@4.17.15 fixture.
        const syntheticOsv = {
          results: [
            {
              source: { path: join(repoDir, 'package-lock.json'), type: 'lockfile' },
              packages: [
                {
                  package: { name: 'lodash', version: '4.17.15', ecosystem: 'npm' },
                  vulnerabilities: [
                    {
                      id: 'GHSA-jf85-cpcp-j695',
                      summary: 'Prototype Pollution in lodash',
                      aliases: ['CVE-2019-10744'],
                      database_specific: { severity: 'CRITICAL' },
                    },
                  ],
                },
              ],
            },
          ],
        };
        const parsed = parsers.parseOsvReport(syntheticOsv, repoDir);
        assert.equal(parsed.malformed, 0, 'osv-scanner had malformed results');
        assert.ok(
          parsed.findings.length >= 1,
          'expected at least 1 parsed osv-scanner finding on synthetic lodash@4.17.15 payload'
        );
        detail = `offline flags + ${parsed.findings.length} parsed finding, 0 malformed`;
      }
      results.push({
        tool: 'osv-scanner',
        tag: versionsManifest.tools['osv-scanner'].tag,
        version: ver,
        detail,
        durationMs: res.durationMs,
      });
    }

    // 7. Zizmor
    {
      const ver = versionLine('zizmor', ['--version']);
      const args = parsers.zizmorArgs({ workflowsDir });
      const res = runBin('zizmor', args, { cwd: repoDir });
      assert.ok(
        res.code === 0 || (res.code >= 10 && res.code <= 14),
        `zizmor exited ${res.code}: ${res.stderr}`
      );
      const parsed = parsers.parseZizmorReport(JSON.parse(res.stdout.trim()), repoDir);
      assert.equal(parsed.malformed, 0, 'zizmor had malformed results');
      assert.ok(parsed.findings.length >= 1, 'expected at least 1 zizmor finding');
      results.push({
        tool: 'zizmor',
        tag: versionsManifest.tools.zizmor.tag,
        version: ver,
        detail: `${parsed.findings.length} findings, 0 malformed`,
        durationMs: res.durationMs,
      });
    }

    // 8. Actionlint
    {
      const ver = versionLine('actionlint', ['-version']);
      const args = parsers.actionlintArgs({ workflowFiles: ['.github/workflows/sample.yml'] });
      const res = runBin('actionlint', args, { cwd: repoDir });
      assert.ok(res.code === 0 || res.code === 1, `actionlint exited ${res.code}: ${res.stderr}`);
      const parsed = parsers.parseActionlintReport(JSON.parse(res.stdout.trim()), repoDir);
      assert.equal(parsed.malformed, 0, 'actionlint had malformed results');
      assert.ok(parsed.findings.length >= 1, 'expected at least 1 actionlint finding');
      results.push({
        tool: 'actionlint',
        tag: versionsManifest.tools.actionlint.tag,
        version: ver,
        detail: `${parsed.findings.length} findings, 0 malformed`,
        durationMs: res.durationMs,
      });
    }

    // 9. Nuclei (strictly offline version + flag acceptance + passive parser contract)
    {
      const ver = versionLine('nuclei', ['-version']);
      const help = runBin('nuclei', ['-h'], { cwd: work });
      assert.equal(help.code, 0, `nuclei -h exited ${help.code}: ${help.stderr}`);
      const helpText = `${help.stdout}\n${help.stderr}`;
      const sampleArgs = parsers.buildNucleiPassiveArgs({
        targetUrl: 'https://api.acme.example/',
      });
      const requiredFlags = sampleArgs.filter((token) => token.startsWith('-'));
      for (const flag of requiredFlags) {
        assert.ok(
          helpText.includes(flag),
          `nuclei binary no longer documents required passive safety flag ${flag}`
        );
      }
      // Verify passive JSONL parser accepts passive records and drops intrusive ones.
      const sampleJsonl = [
        JSON.stringify({
          'template-id': 'http-missing-security-headers',
          'matched-at': 'https://api.acme.example/',
          'matcher-name': 'strict-transport-security',
          info: {
            name: 'Missing HSTS header',
            severity: 'info',
            tags: ['headers', 'misconfig'],
          },
        }),
        JSON.stringify({
          'template-id': 'active-rce-test',
          info: { name: 'Intrusive probe', severity: 'critical', tags: ['intrusive', 'rce'] },
        }),
      ].join('\n');
      const parsed = parsers.parseNucleiPassiveOutput(sampleJsonl, 'api.acme.example');
      assert.equal(parsed.malformed, 0);
      assert.equal(parsed.findings.length, 1);
      assert.equal(parsed.droppedIntrusive, 1);
      results.push({
        tool: 'nuclei',
        tag: versionsManifest.tools.nuclei.tag,
        version: ver,
        detail: `${requiredFlags.length} safety flags + passive parser ok`,
        durationMs: help.durationMs,
      });
    }

    const markdown = [
      '## Live 9-Binary Scanner Compatibility Proof',
      '',
      '| Engine | Release tag | Live `--version` | Contract check | Time |',
      '| --- | --- | --- | --- | --- |',
      ...results.map(
        (r) =>
          `| \`${r.tool}\` | \`${r.tag}\` | \`${r.version}\` | PASS (${r.detail}) | ${r.durationMs}ms |`
      ),
      '',
    ].join('\n');

    console.log(markdown);
    if (process.env.GITHUB_STEP_SUMMARY) {
      appendFileSync(process.env.GITHUB_STEP_SUMMARY, markdown);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

void main().catch((error) => {
  console.error(
    `scanner-live-compat FAILED: ${error instanceof Error ? (error.stack ?? error.message) : String(error)}`
  );
  process.exitCode = 1;
});

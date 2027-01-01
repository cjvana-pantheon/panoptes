import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync, spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { delimiter, join, posix } from 'node:path';
import { parse, parseAllDocuments } from 'yaml';
import { it, expect } from 'vitest';
import { z } from 'zod';
import { SOURCE_IMAGE } from './db-upgrade.mjs';

const read = (path: string) => readFileSync(new URL('../' + path, import.meta.url), 'utf8');
const updates = z
  .object({
    version: z.literal(2),
    updates: z.array(
      z.object({
        'package-ecosystem': z.enum(['npm', 'github-actions', 'docker', 'docker-compose']),
        directory: z.literal('/').optional(),
        directories: z.array(z.string()).optional(),
        schedule: z.object({
          interval: z.enum(['weekly', 'daily']),
          day: z.string().optional(),
          time: z.string().optional(),
          timezone: z.string().optional(),
        }),
        'open-pull-requests-limit': z.int().positive().optional(),
        cooldown: z
          .object({
            'default-days': z.int().nonnegative(),
            'semver-major-days': z.int().nonnegative().optional(),
            'semver-minor-days': z.int().nonnegative().optional(),
            'semver-patch-days': z.int().nonnegative().optional(),
          })
          .optional(),
        groups: z
          .record(
            z.string(),
            z.object({
              'applies-to': z.literal('version-updates'),
              'update-types': z.array(z.enum(['minor', 'patch'])),
            })
          )
          .optional(),
        'target-branch': z.literal('nightly'),
        ignore: z.never().optional(),
      })
    ),
  })
  .parse(parse(read('.github/dependabot.yml'))).updates;

it('routes all root ecosystem updates through nightly without suppressing majors', () => {
  expect(updates.map((item) => item['package-ecosystem']).sort()).toEqual([
    'docker',
    'docker-compose',
    'github-actions',
    'npm',
  ]);
  expect(updates.find((u) => u['package-ecosystem'] === 'npm')?.groups).toMatchObject({
    runtime: {},
    development: {},
  });
  expect(updates.find((u) => u['package-ecosystem'] === 'npm')?.cooldown).toEqual({
    'default-days': 5,
    'semver-major-days': 7,
    'semver-minor-days': 5,
    'semver-patch-days': 3,
  });
  expect(updates.find((u) => u['package-ecosystem'] === 'github-actions')?.cooldown).toEqual({
    'default-days': 3,
  });
});

it('covers the directory of every published Dockerfile', () => {
  for (const update of updates) {
    const docker = update['package-ecosystem'] === 'docker';
    expect(update.directories ?? [update.directory]).toEqual(
      docker ? ['/', '/sensor/ebpf'] : ['/']
    );
  }
});

it('schedules weekly grouped updates across all four ecosystems in UTC', () => {
  const schedule = Object.fromEntries(updates.map((u) => [u['package-ecosystem'], u.schedule]));
  const timezone = 'UTC';
  expect(schedule).toEqual({
    npm: { interval: 'weekly', day: 'monday', time: '06:00', timezone },
    'github-actions': { interval: 'weekly', day: 'monday', time: '06:00', timezone },
    docker: { interval: 'weekly', day: 'monday', time: '06:00', timezone },
    'docker-compose': { interval: 'weekly', day: 'monday', time: '06:00', timezone },
  });
});

it('checks a single root lockfile for all app, package and catalog updates', () => {
  const workspace = z
    .object({ packages: z.array(z.string()), catalog: z.record(z.string(), z.string()) })
    .parse(parse(read('pnpm-workspace.yaml')));
  expect(workspace.packages.sort()).toEqual(['apps/*', 'packages/*']);
  const paths = [
    '.',
    ...['apps', 'packages'].flatMap((dir) =>
      readdirSync(new URL('../' + dir, import.meta.url), { withFileTypes: true })
        .filter((d) => d.isDirectory() && d.name !== 'node_modules')
        .map((d) => dir + '/' + d.name)
    ),
  ];
  const lock = parseAllDocuments(read('pnpm-lock.yaml')).map((d) => {
    expect(d.errors).toEqual([]);
    return z.object({ importers: z.record(z.string(), z.unknown()) }).parse(d.toJS());
  });
  const packages = lock.find((l) => Object.hasOwn(l.importers, 'apps/site'));
  expect(Object.keys(packages?.importers ?? {}).sort()).toEqual(paths.sort());
  const docker = read('Dockerfile');
  for (const path of paths.filter((p) => p !== '.'))
    expect(docker).toContain('COPY ' + path + '/package.json ');
  expect(docker).toContain('packageManager');
  expect(docker).toContain('pnpm install --frozen-lockfile --ignore-scripts --prefer-offline');
  const [dependencies, rest] = docker.split('FROM dependencies AS build');
  expect(dependencies).toContain(
    'id=panoptes-pnpm-bin-${TARGETARCH},target=/var/cache/panoptes/pnpm-bin,sharing=locked'
  );
  expect(dependencies).toContain('PNPM_SHA256_AMD64=');
  expect(dependencies).toContain('PNPM_SHA256_ARM64=');
  expect(dependencies).toContain('sha256sum -c -');
  expect(dependencies).not.toMatch(/\bnpm install\b/);
  expect(dependencies).toContain(
    'id=panoptes-pnpm-${TARGETARCH},target=/var/cache/panoptes/pnpm,sharing=locked'
  );
  expect(dependencies).toContain('--store-dir=/var/cache/panoptes/pnpm');
  expect(dependencies).toContain(
    'id=panoptes-pnpm-meta-${TARGETARCH},target=/root/.cache/pnpm,sharing=locked'
  );
  expect(rest).not.toContain('--mount=type=cache');
});

it('includes the exact images imported by the site in Docker builds', () => {
  const files = readdirSync(new URL('../apps/site/src/', import.meta.url), {
    recursive: true,
    encoding: 'utf8',
  });
  const images = new Set<string>();
  for (const name of files) {
    if (!/\.tsx?$/.test(name) || /\.(spec|test)\.tsx?$/.test(name)) continue;
    const path = 'apps/site/src/' + name.replaceAll('\\', '/');
    for (const [, image] of read(path).matchAll(
      /^\s*import\s+\w+\s+from\s+['"](\.[^'"]+\.(?:webp|avif|svg|png|jpe?g|gif))['"]/gm
    )) {
      if (image) images.add(posix.join(posix.dirname(path), image));
    }
  }
  expect(images.size).toBeGreaterThan(0);
  const inputs = read('.dockerignore')
    .split(/\r?\n/)
    .filter(
      (line) =>
        line.startsWith('!apps/site/src/') && /\.(?:webp|avif|svg|png|jpe?g|gif)$/.test(line)
    );
  expect(inputs.sort()).toEqual(Array.from(images, (path) => '!' + path).sort());
});

it('keeps all public GHAS and CI workflows least-privilege and pinned by immutable 40-char SHA', () => {
  const workflowFiles = readdirSync(new URL('../.github/workflows', import.meta.url))
    .filter((name) => name.endsWith('.yml') || name.endsWith('.yaml'))
    .sort();
  expect(workflowFiles).toEqual([
    'buttonmash.yml',
    'codeql.yml',
    'dependency-review.yml',
    'fuzz.yml',
    'nightly.yml',
    'pages.yml',
    'release-ghcr.yml',
    'scorecard.yml',
    'verify.yml',
  ]);

  for (const name of workflowFiles) {
    const source = read('.github/workflows/' + name);
    const parsed = z
      .object({
        permissions: z.object({}).strict(),
        jobs: z.record(
          z.string(),
          z.object({
            'runs-on': z.literal('ubuntu-latest'),
            'timeout-minutes': z.number().min(1).max(60),
            permissions: z.record(z.string(), z.enum(['read', 'write'])),
          })
        ),
      })
      .parse(parse(source));
    expect(Object.keys(parsed.jobs).length, name).toBeGreaterThan(0);

    const actions = [...source.matchAll(/uses:\s+([^\s]+)/g)];
    expect(actions.length, name).toBeGreaterThan(0);
    for (const [, ref] of actions) {
      expect(ref, name + ' -> ' + ref).toMatch(/@[0-9a-f]{40}$/);
    }
    if (source.includes('actions/checkout@')) {
      expect(source, name).toContain('persist-credentials: false');
    }
    expect(source, name).not.toContain('pull_request_target');
    expect(source, name).not.toContain('actions/attest-sbom@');
  }

  const verifySource = read('.github/workflows/verify.yml');
  const ci = z
    .object({
      on: z
        .object({ pull_request: z.unknown(), push: z.object({ branches: z.array(z.string()) }) })
        .strict(),
    })
    .parse(parse(verifySource));
  expect(Object.hasOwn(ci.on, 'pull_request')).toBe(true);
  expect(ci.on.push.branches).toContain('main');
  expect(verifySource).not.toContain('github.event.repository.private');
  expect(verifySource).toContain('pnpm install --frozen-lockfile');
  expect(verifySource).toContain('pnpm lint');
  expect(verifySource).toContain('pnpm typecheck');
  expect(verifySource).toContain('pnpm test');
  expect(verifySource).toContain('pnpm run docs:check');
  expect(verifySource).toContain('pnpm run brand');
  expect(verifySource).toContain('pnpm build');
  expect(verifySource).toContain('pnpm e2e');
  expect(verifySource).toContain('scripts/recovery.test.ts');
  expect(verifySource).toContain('scripts/scanner-live-compat.mjs');
  expect(verifySource).toContain('scripts/opengrep-rules.test.ts');
  expect(verifySource).toContain('actionlint');
  expect(verifySource).toContain('helm lint charts/panoptes');
  expect(verifySource).toContain('NOTICE.txt');
  expect(verifySource).toContain('context: sensor/ebpf');
  expect(verifySource).toContain("PANOPTES_TEST_HELM: '1'");

  const fuzzSource = read('.github/workflows/fuzz.yml');
  expect(fuzzSource).toContain('PANOPTES_FUZZ_ITERATIONS');
  expect(fuzzSource).toContain('src/fuzz.test.ts');
  expect(fuzzSource).toContain('src/webauthn-fuzz.test.ts');

  const buttonmashSource = read('.github/workflows/buttonmash.yml');
  expect(buttonmashSource).toContain('pnpm run test:buttonmash');
  expect(buttonmashSource).toContain('buttonmash-report');

  const nightlySource = read('.github/workflows/nightly.yml');
  expect(nightlySource).toContain('group: nightly-qualification');
  expect(nightlySource.match(/uses:\s+actions\/checkout@/g)?.length).toBe(6);
  expect(nightlySource).toContain(
    'OPENGREP_VERSION=${{ needs.scanner-live-compat.outputs.opengrep }}'
  );
  expect(nightlySource).toContain('NUCLEI_VERSION=${{ needs.scanner-live-compat.outputs.nuclei }}');
  expect(nightlySource).toContain('actionlint');
  expect(nightlySource).toContain('helm lint charts/panoptes');
  expect(nightlySource).toContain("PANOPTES_TEST_HELM: '1'");
  expect(nightlySource).toContain('shellcheck');
  expect(nightlySource).toContain('pnpm run test:buttonmash');
  expect(nightlySource).toContain('scripts/scanner-live-compat.mjs');
  expect(nightlySource).toContain('scripts/nightly-promo.mjs');
  expect(nightlySource).toContain('secrets.PANOPTES_PROMOTE_TOKEN || secrets.GITHUB_TOKEN');
  expect(nightlySource).toContain('--body-out promotion-pr-body.md');
  expect(nightlySource).toContain('ghcr.io/eventools-io/panoptes/desk');
  expect(nightlySource).toContain('ghcr.io/eventools-io/panoptes/scanner');
  expect(nightlySource).toContain('actions/attest-build-provenance@');
  expect(nightlySource).toContain('actions/attest@');

  const releaseSource = read('.github/workflows/release-ghcr.yml');
  expect(releaseSource).toContain('linux/amd64,linux/arm64');
  expect(releaseSource).toContain('OPENGREP_VERSION=${{ needs.scanner-compat.outputs.opengrep }}');
  expect(releaseSource).toContain('NUCLEI_VERSION=${{ needs.scanner-compat.outputs.nuclei }}');
  expect(releaseSource).toContain('ghcr.io/eventools-io/panoptes/desk');
  expect(releaseSource).toContain('ghcr.io/eventools-io/panoptes/scanner');
  expect(releaseSource).toContain('scripts/scanner-live-compat.mjs');
  expect(releaseSource).toContain('actions/attest-build-provenance@');
  expect(releaseSource).toContain('actions/attest@');
  expect(releaseSource).toContain('panoptes-release.sigstore.json');
  expect(releaseSource).toContain('release-assets/SHA256SUMS.txt');
  expect(releaseSource).toContain('oci://ghcr.io/eventools-io/charts');
  expect(releaseSource).toContain('source/.github/release-notes/$RELEASE_TAG.md');

  const pagesSource = read('.github/workflows/pages.yml');
  expect(pagesSource).not.toContain('continue-on-error: true');
});

it('tests, publishes and promotes one single commit in a nightly run', () => {
  const job = z.object({
    needs: z.union([z.string().transform((name) => [name]), z.array(z.string())]).default([]),
    if: z.string().optional(),
    permissions: z.record(z.string(), z.string()),
    steps: z.array(
      z.object({
        uses: z.string().optional(),
        run: z.string().optional(),
        env: z.record(z.string(), z.unknown()).optional(),
        with: z.record(z.string(), z.unknown()).optional(),
      })
    ),
  });
  const { jobs } = z
    .object({ jobs: z.record(z.string(), job) })
    .parse(parse(read('.github/workflows/nightly.yml')));

  // A scheduled run belongs to main. It only starts a run on nightly, where GitHub gives every job
  // the same commit.
  const { 'start-on-nightly': start, ...onNightly } = jobs;
  expect(start?.if).toBe("${{ github.ref != 'refs/heads/nightly' }}");
  expect(start?.permissions).toEqual({ actions: 'write' });
  expect(start?.steps.map(({ run }) => run).join('\n')).toContain('--ref nightly');
  for (const [name, { needs, if: condition, steps }] of Object.entries(onNightly)) {
    if (needs.length === 0) {
      expect(condition, name).toBe("${{ github.ref == 'refs/heads/nightly' }}");
    }
    // With a branch name here, each job would start from whatever was pushed in the meantime.
    for (const { with: options } of steps.filter(({ uses }) =>
      uses?.startsWith('actions/checkout@')
    )) {
      expect(options, name).not.toHaveProperty('ref');
    }
  }

  // Running an old run again must not put an older image back on the channel.
  const tests = ['verify', 'e2e-and-recovery', 'buttonmash', 'scanner-live-compat'];
  expect(jobs['still-current']?.needs.sort()).toEqual([...tests].sort());
  expect(jobs['publish-nightly']?.needs).toEqual(
    expect.arrayContaining(['still-current', ...tests])
  );
  expect(jobs['publish-nightly']?.if).toBe("${{ needs.still-current.outputs.answer == 'true' }}");
  expect(jobs['promote-pr']?.needs).toContain('publish-nightly');
  expect(jobs['promote-pr']?.steps.map(({ run }) => run).join('\n')).toContain(
    '--commit "$GITHUB_SHA"'
  );
});

it('compares the commit with the tip of nightly again in the job that publishes', () => {
  const { jobs } = z
    .object({
      jobs: z.object({
        'publish-nightly': z.object({
          steps: z.array(
            z.object({
              run: z.string().optional(),
              env: z.record(z.string(), z.unknown()).optional(),
              if: z.string().optional(),
              'continue-on-error': z.unknown().optional(),
            })
          ),
        }),
      }),
    })
    .parse(parse(read('.github/workflows/nightly.yml')));
  const [first, ...later] = jobs['publish-nightly'].steps;
  expect(first?.env).toEqual({ GH_TOKEN: '${{ github.token }}' });
  expect(first).not.toHaveProperty('if');
  expect(first).not.toHaveProperty('continue-on-error');
  // A step without a condition does not run after a failure.
  for (const step of later) expect(step).not.toHaveProperty('if');

  // "Re-run failed jobs" keeps the commit and the answer of still-current from the first attempt.
  const directory = mkdtempSync(join(tmpdir(), 'nightly-tip-'));
  try {
    const qualified = 'a'.repeat(40);
    const publishWith = (gh: string) => {
      writeFileSync(join(directory, 'gh'), `#!/bin/sh\n${gh}\n`, { mode: 0o755 });
      return spawnSync('bash', ['-c', first?.run ?? ''], {
        encoding: 'utf8',
        timeout: 20_000,
        env: {
          PATH: `${directory}${delimiter}${process.env.PATH ?? ''}`,
          GITHUB_REPOSITORY: 'example/panoptes',
          GITHUB_SHA: qualified,
        },
      });
    };
    expect(publishWith(`echo ${qualified}`).status).toBe(0);
    const moved = publishWith(`echo ${'b'.repeat(40)}`);
    expect(moved.status).toBe(1);
    expect(moved.stdout).toContain('::error title=Nothing published::');
    expect(publishWith('exit 4').status).not.toBe(0);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

it('ships written release notes with a major version', () => {
  const { version } = z
    .object({ version: z.string().regex(/^\d+\.\d+\.\d+$/) })
    .parse(parse(read('charts/panoptes/Chart.yaml')));
  if (!version.endsWith('.0.0')) return;
  const notes = read('.github/release-notes/v' + version + '.md');
  expect(notes).toContain('### Before you upgrade');
});

it('checks installed package notices before a database or site build is needed', () => {
  const result = execFileSync(process.execPath, ['scripts/notices.mjs', '--check'], {
    encoding: 'utf8',
    timeout: 20_000,
  });
  expect(result).toMatch(/^Verified notices for [1-9]\d* third-party packages\./);
});

it('runs notice and maintenance checks in verify static lane before lint, typecheck and tests', () => {
  const steps = z.object({ steps: z.array(z.object({ run: z.string().optional() })) });
  const { jobs } = z
    .object({
      jobs: z.object({
        static: steps,
        tests: steps,
        'browser-e2e': steps,
        recovery: steps,
        'docker-smoke': steps,
        'verify-gate': steps,
      }),
    })
    .parse(parse(read('.github/workflows/verify.yml')));
  const install = jobs.static.steps.findIndex((step) => step.run?.startsWith('pnpm install '));
  expect(install).toBeGreaterThanOrEqual(0);
  expect(jobs.static.steps[install + 1]?.run).toContain('scripts/notices.mjs --check');
  expect(jobs.static.steps[install + 1]?.run).toContain('scripts/maintenance.test.ts');
  expect(jobs.static.steps[install + 1]?.run).toContain('scripts/opengrep-rules.test.ts');
});

it('runs every browser spec file on pull requests and before a nightly image', () => {
  const step = z.object({ name: z.string().optional(), run: z.string().optional() });
  const lane = z.object({
    strategy: z.object({
      'fail-fast': z.literal(false),
      matrix: z.strictObject({ shard: z.array(z.int()) }),
    }),
    steps: z.array(step),
  });
  for (const [file, job] of [
    ['verify.yml', 'browser-e2e'],
    ['nightly.yml', 'e2e-and-recovery'],
  ] as const) {
    const { jobs } = z
      .object({ jobs: z.record(z.string(), z.unknown()) })
      .parse(parse(read('.github/workflows/' + file)));
    const { strategy, steps } = lane.parse(jobs[job]);
    const { shard } = strategy.matrix;
    expect(shard, file).toEqual(shard.map((_, index) => index + 1));
    // A list of files or a filter here would leave specs out without a failure.
    expect(
      steps.flatMap(({ run }) => (run?.includes('pnpm e2e') ? [run.trim()] : [])),
      file
    ).toEqual(['pnpm e2e --shard=${{ matrix.shard }}/' + String(shard.length)]);
  }
  const specs = readdirSync('e2e').filter((name) => name.endsWith('.spec.ts'));
  expect(specs.length).toBeGreaterThan(0);
  expect(specs.filter((name) => !name.endsWith('.operations.spec.ts'))).toEqual([]);
  expect(read('e2e/operations.config.ts')).toContain("testMatch: '*.operations.spec.ts'");
});

it('locks every Node stage and the database to multi-platform image digests', () => {
  const stages = [...read('Dockerfile').matchAll(/^FROM (?:--platform=(\S+) )?(\S+) AS (\S+)$/gm)];
  const bases = stages.map((m) => m[2]);
  expect([...read('Dockerfile').matchAll(/^FROM /gm)]).toHaveLength(6);
  expect(bases[0]).toMatch(/^node:[^@]+@sha256:[0-9a-f]{64}$/);
  expect(bases[1]).toBe('dependencies');
  expect(bases[2]).toBe(bases[0]);
  expect(bases[3]).toBe('build');
  expect(bases[4]).toBe(bases[0]);
  expect(bases[5]).toBe(bases[0]);
  // Compose builds the last stage for the API and worker. The optional scanner and its engine
  // stage must stay named targets before it, so the default image never gains git, opengrep,
  // gitleaks or a package manager step.
  // Only the engine stage, which just downloads files, runs on the build machine's own platform.
  // Node can crash there under emulation. The other stages must run on the target platform.
  expect(stages.map((m) => [m[3], m[1]])).toEqual([
    ['dependencies', undefined],
    ['build', undefined],
    ['engines', '$BUILDPLATFORM'],
    ['scanner-notices', undefined],
    ['scanner', undefined],
    ['runtime', undefined],
  ]);
  const database = z.object({
    image: z.string(),
    volumes: z.array(z.string()),
    // PostgreSQL only refuses older files on the volume while this keeps the image's default.
    environment: z.object({ PGDATA: z.never().optional() }),
  });
  const [source, installed] = ['compose.yaml', 'docker-compose.yml'].map(
    (file) =>
      z.object({ services: z.object({ db: database }) }).parse(parse(read(file))).services.db
  );
  expect(
    source?.image,
    'A PostgreSQL major change requires a tested data migration. See docs/runners.md.'
  ).toMatch(/^postgres:19@sha256:[0-9a-f]{64}$/);
  expect(source?.volumes).toEqual(['database:/var/lib/postgresql']);
  expect(installed).toEqual(source);
  expect(SOURCE_IMAGE).toMatch(/^postgres:17@sha256:[0-9a-f]{64}$/);
});

it('keeps the browser database on the same major with temporary storage', () => {
  const db = z.object({
    image: z.never().optional(),
    environment: z.never().optional(),
    volumes: z.tuple([
      z.object({
        type: z.literal('tmpfs'),
        target: z.literal('/var/lib/postgresql'),
        tmpfs: z.object({ size: z.literal(3 * 1024 ** 3) }),
      }),
    ]),
  });
  z.object({ services: z.object({ db }) }).parse(
    parse(read('infra/actions/compose.journeys.yaml'))
  );
});

it('normalizes only the shipped assets for a non-root runtime under a private umask', () => {
  const dockerfile = read('Dockerfile');
  expect(dockerfile).not.toContain('http://snapshot.debian.org');
  expect(dockerfile).toContain('https://snapshot.debian.org');
  const scannerStage = dockerfile.split(' AS scanner\n')[1]?.split('FROM ')[0] ?? '';
  expect(scannerStage).toContain('HEALTHCHECK ');
  const runtime = dockerfile.split(' AS runtime')[1] ?? '';
  for (const tree of ['api', 'worker', 'site', 'rules']) {
    const input = tree === 'rules' ? 'rules/' : '/src/apps/' + tree + '/dist/';
    expect(runtime).toContain('--chown=root:node --chmod=u=rX,g=rX,o= ' + input + ' ' + tree + '/');
  }
  expect(runtime).toContain('HEALTHCHECK ');
  expect(runtime).toContain('install -d -m 0700 -o node -g node /var/lib/panoptes/plan');
  expect(runtime).toMatch(/\nUSER node\n/);
});

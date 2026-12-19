// Pure deterministic multi-ecosystem typosquatting and combosquatting detector.
// Zero external dependencies. Uses Damerau-Levenshtein edit distance (with adjacent
// transpositions), delimiter normalization, scope-confusion heuristics, and combosquat
// affix matching against curated top-package corpora plus a repository's own dependencies.

import type { LockfileEcosystem } from './lockfile-diff.js';

export type TyposquatReason =
  | 'damerau_levenshtein'
  | 'delimiter_confusion'
  | 'scope_confusion'
  | 'combosquat_affix'
  | 'action_owner_typosquat'
  | 'action_repo_typosquat';

export interface TyposquatMatch {
  ecosystem: LockfileEcosystem;
  candidate: string;
  target: string;
  reason: TyposquatReason;
  distance: number;
  confidence: 'high' | 'medium';
  fromRepoCorpus: boolean;
  detail: string;
}

export interface TyposquatOptions {
  /** Existing dependencies already trusted by the repository (catches internal typosquats). */
  existingDependencies?: readonly string[];
  /** Additional package names explicitly allowed by the organization. */
  allowlist?: readonly string[];
}

const MAX_COMPARE_LENGTH = 128;
const MIN_EDIT_DISTANCE_LEN = 4;

/** Known official npm scopes whose legitimate scoped packages should not be flagged as unscoped spoofs. */
const KNOWN_OFFICIAL_SCOPES: ReadonlySet<string> = new Set([
  '@types',
  '@babel',
  '@angular',
  '@aws-sdk',
  '@nestjs',
  '@radix-ui',
  '@tanstack',
  '@vercel',
  '@sveltejs',
  '@vue',
  '@vitejs',
  '@vitest',
  '@eslint',
  '@typescript-eslint',
  '@sentry',
  '@supabase',
  '@stripe',
  '@anthropic-ai',
  '@openai',
  '@google-cloud',
  '@azure',
  '@testing-library',
  '@hookform',
  '@trpc',
  '@prisma',
  '@cloudflare',
  '@playwright',
  '@octokit',
  '@actions',
  '@github',
  '@emotion',
  '@mui',
  '@chakra-ui',
  '@headlessui',
  '@heroicons',
  '@remix-run',
  '@apollo',
  '@graphql-tools',
  '@opentelemetry',
  '@fastify',
  '@hono',
  '@renovatebot',
  '@panoptes',
  '@eventools',
]);

const COMBOSQUAT_SUFFIXES: readonly string[] = [
  '-js',
  '_js',
  '-node',
  '_node',
  '-nodejs',
  '_nodejs',
  '-utils',
  '_utils',
  '-util',
  '_util',
  '-cli',
  '_cli',
  '-sdk',
  '_sdk',
  '-official',
  '_official',
  '-auth',
  '_auth',
  '-lib',
  '_lib',
  '-pkg',
  '_pkg',
  '-core',
  '_core',
  '-api',
  '_api',
  '-client',
  '_client',
  '-helper',
  '_helper',
  '-helpers',
  '_helpers',
  '-wrapper',
  '_wrapper',
  '-fix',
  '_fix',
  '-pro',
  '_pro',
  '-dev',
  '_dev',
];

const COMBOSQUAT_PREFIXES: readonly string[] = [
  'official-',
  'official_',
  'node-',
  'node_',
  'py-',
  'py_',
  'python-',
  'python_',
  'rust-',
  'rust_',
];

export const TOP_NPM_PACKAGES: readonly string[] = [
  'lodash',
  'lodash-es',
  'express',
  'react',
  'react-dom',
  'react-router',
  'react-router-dom',
  'next',
  'typescript',
  'axios',
  'chalk',
  'commander',
  'debug',
  'dotenv',
  'eslint',
  'prettier',
  'vitest',
  'jest',
  'webpack',
  'webpack-cli',
  'vite',
  'esbuild',
  'rollup',
  'zod',
  'semver',
  'yaml',
  'uuid',
  'dayjs',
  'moment',
  'date-fns',
  'cross-env',
  'rimraf',
  'glob',
  'minimist',
  'yargs',
  'inquirer',
  'ora',
  'execa',
  'got',
  'node-fetch',
  'cross-fetch',
  'undici',
  'socket.io',
  'fastify',
  'koa',
  'hono',
  'cors',
  'helmet',
  'body-parser',
  'cookie-parser',
  'jsonwebtoken',
  'bcryptjs',
  'bcrypt',
  'argon2',
  'passport',
  'prisma',
  'drizzle-orm',
  'mysql2',
  'ioredis',
  'redis',
  'mongoose',
  'sequelize',
  'knex',
  'postgres',
  'rxjs',
  'zustand',
  'redux',
  'tailwindcss',
  'postcss',
  'postcss-cli',
  'autoprefixer',
  'clsx',
  'lucide-react',
  'framer-motion',
  'three',
  'playwright',
  'puppeteer',
  'cheerio',
  'sharp',
  'jszip',
  'adm-zip',
  'multer',
  'nodemailer',
  'stripe',
  'openai',
  'graphql',
  'electron',
  'svelte',
  'vue',
  'nuxt',
  'astro',
  'solid-js',
  'typeorm',
  'pino',
  'winston',
  'morgan',
  'supertest',
  'nock',
  'sinon',
  'chai',
  'mocha',
  'ts-node',
  'tsup',
  'turbo',
  'lerna',
  'husky',
  'lint-staged',
  'chokidar',
  'fs-extra',
  'mkdirp',
  'which',
  'ajv',
  'formidable',
  'busboy',
  'lru-cache',
  'p-limit',
  'p-queue',
  'bluebird',
  'async',
  'ramda',
  'immer',
  'nanoid',
  'ulid',
  'mime-types',
  'iconv-lite',
  'ua-parser-js',
  'marked',
  'dompurify',
  'handlebars',
  'mustache',
  'ejs',
  'pug',
  'minimatch',
  'picomatch',
  'micromatch',
  'fast-glob',
  'globby',
  'resolve',
  'acorn',
  'terser',
  'source-map',
  'browserslist',
  'caniuse-lite',
  'eslint-utils',
  'next-auth',
  'class-variance-authority',
  'smol-toml',
  '@babel/core',
  '@babel/preset-env',
  '@types/node',
  '@types/react',
  '@types/express',
  '@angular/core',
  '@nestjs/core',
  '@aws-sdk/client-s3',
  '@tanstack/react-query',
  '@supabase/supabase-js',
  '@anthropic-ai/sdk',
  '@sentry/node',
  '@playwright/test',
  '@eslint/js',
  '@typescript-eslint/parser',
];

export const TOP_PYPI_PACKAGES: readonly string[] = [
  'requests',
  'urllib3',
  'certifi',
  'charset-normalizer',
  'idna',
  'boto3',
  'botocore',
  'numpy',
  'pandas',
  'scipy',
  'scikit-learn',
  'matplotlib',
  'pillow',
  'torch',
  'tensorflow',
  'transformers',
  'openai',
  'anthropic',
  'langchain',
  'fastapi',
  'flask',
  'django',
  'starlette',
  'uvicorn',
  'gunicorn',
  'pydantic',
  'sqlalchemy',
  'alembic',
  'psycopg2',
  'psycopg2-binary',
  'asyncpg',
  'redis',
  'celery',
  'aiohttp',
  'httpx',
  'beautifulsoup4',
  'lxml',
  'scrapy',
  'selenium',
  'playwright',
  'pytest',
  'mypy',
  'ruff',
  'black',
  'flake8',
  'isort',
  'click',
  'typer',
  'rich',
  'pyyaml',
  'toml',
  'tomli',
  'cryptography',
  'pyjwt',
  'passlib',
  'bcrypt',
  'paramiko',
  'fabric',
  'jinja2',
  'markupsafe',
  'werkzeug',
  'itsdangerous',
  'python-dotenv',
  'python-dateutil',
  'pytz',
  'packaging',
  'setuptools',
  'wheel',
  'poetry',
  'virtualenv',
  'colorama',
  'tqdm',
  'tabulate',
  'protobuf',
  'grpcio',
  'sentry-sdk',
  'stripe',
  'twilio',
  'google-cloud-storage',
  'azure-identity',
  'kubernetes',
  'docker',
  'ansible',
  'networkx',
  'sympy',
  'opencv-python',
  'polars',
  'duckdb',
  'pyarrow',
  'dask',
  'numba',
  'cython',
  'cffi',
  'typing-extensions',
  'attrs',
  'cattrs',
  'structlog',
  'loguru',
  'tenacity',
  'cachetools',
  'filelock',
  'platformdirs',
  'psutil',
];

export const TOP_CARGO_PACKAGES: readonly string[] = [
  'serde',
  'serde_json',
  'serde_derive',
  'tokio',
  'tokio-util',
  'futures',
  'async-trait',
  'reqwest',
  'hyper',
  'axum',
  'actix-web',
  'rocket',
  'warp',
  'tonic',
  'tower',
  'tower-http',
  'clap',
  'clap_derive',
  'structopt',
  'anyhow',
  'thiserror',
  'eyre',
  'tracing',
  'tracing-subscriber',
  'env_logger',
  'rand',
  'rand_core',
  'chrono',
  'time',
  'uuid',
  'regex',
  'once_cell',
  'lazy_static',
  'itertools',
  'rayon',
  'crossbeam',
  'dashmap',
  'parking_lot',
  'bytes',
  'pest',
  'quote',
  'proc-macro2',
  'bindgen',
  'libc',
  'winapi',
  'windows',
  'ring',
  'rustls',
  'openssl',
  'sha2',
  'hmac',
  'aes-gcm',
  'ed25519-dalek',
  'x25519-dalek',
  'base64',
  'http',
  'sqlx',
  'diesel',
  'rusqlite',
  'redis',
  'mongodb',
  'toml',
  'serde_yaml',
  'flate2',
  'walkdir',
  'glob',
  'tempfile',
  'dirs',
  'home',
  'semver',
  'num-traits',
  'bitflags',
  'smallvec',
  'indexmap',
  'ahash',
  'strum',
  'derive_more',
  'cfg-if',
  'prost',
];

export const TOP_GITHUB_ACTIONS: readonly string[] = [
  'actions/checkout',
  'actions/setup-node',
  'actions/setup-python',
  'actions/setup-go',
  'actions/setup-java',
  'actions/setup-dotnet',
  'actions/cache',
  'actions/upload-artifact',
  'actions/download-artifact',
  'actions/github-script',
  'actions/attest-build-provenance',
  'actions/attest-sbom',
  'actions/configure-pages',
  'actions/deploy-pages',
  'actions/upload-pages-artifact',
  'github/codeql-action',
  'docker/setup-buildx-action',
  'docker/login-action',
  'docker/build-push-action',
  'docker/metadata-action',
  'docker/setup-qemu-action',
  'pnpm/action-setup',
  'oven-sh/setup-bun',
  'dtolnay/rust-toolchain',
  'Swatinem/rust-cache',
  'astral-sh/setup-uv',
  'aws-actions/configure-aws-credentials',
  'google-github-actions/auth',
  'azure/login',
  'hashicorp/setup-terraform',
  'codecov/codecov-action',
  'softprops/action-gh-release',
  'peter-evans/create-pull-request',
  'dorny/paths-filter',
  'ossf/scorecard-action',
  'aquasecurity/trivy-action',
  'gitleaks/gitleaks-action',
  'rhysd/actionlint',
];

/** Legitimate sibling packages that share stems/affixes with top packages and must not false-positive. */
const LEGITIMATE_SIBLINGS: Readonly<Record<LockfileEcosystem, ReadonlySet<string>>> = {
  npm: new Set([
    ...TOP_NPM_PACKAGES.map((p) => p.toLowerCase()),
    'lodash.merge',
    'lodash.debounce',
    'lodash.throttle',
    'lodash.clonedeep',
    'lodash.get',
    'lodash.set',
    'lodash.isequal',
    'react-scripts',
    'react-test-renderer',
    'react-is',
    'react-refresh',
    'eslint-plugin-react',
    'eslint-config-prettier',
    'prettier-plugin-tailwindcss',
    'vite-plugin-pwa',
    'babel-loader',
    'ts-loader',
    'css-loader',
    'style-loader',
    'postcss-loader',
    'express-session',
    'express-rate-limit',
    'express-validator',
    'chalk-template',
    'jest-environment-jsdom',
    'vitest-canvas-mock',
    'yaml-eslint-parser',
    'semver-compare',
    'cross-spawn',
    'glob-parent',
    'uuid-validate',
    'moment-timezone',
    'zod-to-json-schema',
    'dotenv-expand',
    'dotenv-safe',
    'pino-pretty',
    'pino-http',
    'axios-retry',
    'node-gyp',
    'node-forge',
    'node-cron',
    'node-cache',
    'ws',
    'qs',
    'ms',
    'pg',
    'tsx',
    'joi',
    'yup',
    'msw',
    'tar',
  ]),
  pypi: new Set([
    ...TOP_PYPI_PACKAGES.map((p) => p.toLowerCase().replace(/[-_.]+/g, '-')),
    'requests-oauthlib',
    'requests-toolbelt',
    'requests-mock',
    'flask-cors',
    'flask-login',
    'flask-sqlalchemy',
    'flask-wtf',
    'django-rest-framework',
    'djangorestframework',
    'django-cors-headers',
    'django-filter',
    'pytest-cov',
    'pytest-asyncio',
    'pytest-mock',
    'pytest-xdist',
    'pydantic-settings',
    'pydantic-core',
    'sqlalchemy-utils',
    'uvicorn-worker',
    'fastapi-users',
    'pip',
    'six',
    'uv',
  ]),
  cargo: new Set([
    ...TOP_CARGO_PACKAGES.map((p) => p.toLowerCase()),
    'serde_bytes',
    'serde_repr',
    'serde_with',
    'serde_urlencoded',
    'tokio-stream',
    'tokio-rustls',
    'tokio-native-tls',
    'tokio-tungstenite',
    'futures-util',
    'futures-core',
    'futures-channel',
    'hyper-util',
    'hyper-tls',
    'hyper-rustls',
    'axum-extra',
    'clap_builder',
    'clap_lex',
    'clap_complete',
    'tracing-core',
    'tracing-futures',
    'tracing-log',
    'rand_chacha',
    'rand_distr',
    'http-body',
    'http-body-util',
    'sqlx-core',
    'sqlx-postgres',
    'sqlx-macros',
    'rustls-webpki',
    'rustls-pemfile',
    'proc-macro-crate',
    'log',
    'nom',
    'syn',
    'cc',
    'nix',
    'hex',
    'url',
    'csv',
    'tar',
    'zip',
  ]),
  'github-actions': new Set(TOP_GITHUB_ACTIONS.map((a) => a.toLowerCase())),
};

export function canonicalCorpusFor(ecosystem: LockfileEcosystem): readonly string[] {
  switch (ecosystem) {
    case 'npm':
      return TOP_NPM_PACKAGES;
    case 'pypi':
      return TOP_PYPI_PACKAGES;
    case 'cargo':
      return TOP_CARGO_PACKAGES;
    case 'github-actions':
      return TOP_GITHUB_ACTIONS;
  }
}

/**
 * Computes exact Optimal String Alignment (Damerau-Levenshtein) edit distance supporting
 * insertions, deletions, substitutions, and adjacent transpositions (cost 1 each).
 */
export function damerauLevenshtein(a: string, b: string): number {
  if (a === b) return 0;
  const s = a.slice(0, MAX_COMPARE_LENGTH);
  const t = b.slice(0, MAX_COMPARE_LENGTH);
  const m = s.length;
  const n = t.length;
  if (m === 0) return n;
  if (n === 0) return m;

  const d: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i += 1) {
    const row = d[i];
    if (row !== undefined) row[0] = i;
  }
  for (let j = 0; j <= n; j += 1) {
    const row0 = d[0];
    if (row0 !== undefined) row0[j] = j;
  }

  for (let i = 1; i <= m; i += 1) {
    const row = d[i];
    const prevRow = d[i - 1];
    const prevPrevRow = d[i - 2];
    if (row === undefined || prevRow === undefined) continue;
    for (let j = 1; j <= n; j += 1) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      let best = Math.min(
        (prevRow[j] ?? 0) + 1, // deletion
        (row[j - 1] ?? 0) + 1, // insertion
        (prevRow[j - 1] ?? 0) + cost // substitution
      );
      if (
        i > 1 &&
        j > 1 &&
        prevPrevRow !== undefined &&
        s[i - 1] === t[j - 2] &&
        s[i - 2] === t[j - 1]
      ) {
        best = Math.min(best, (prevPrevRow[j - 2] ?? 0) + 1); // transposition
      }
      row[j] = best;
    }
  }
  return d[m]?.[n] ?? Math.max(m, n);
}

function normalizeName(ecosystem: LockfileEcosystem, raw: string): string {
  const lower = raw.trim().toLowerCase();
  if (ecosystem === 'pypi') return lower.replace(/[-_.]+/g, '-');
  return lower;
}

function stripDelimiters(name: string): string {
  return name.replace(/[-_.]/g, '');
}

function splitNpmScope(name: string): { scope: string | null; pkg: string } {
  if (name.startsWith('@')) {
    const slash = name.indexOf('/');
    if (slash > 1) {
      return { scope: name.slice(0, slash), pkg: name.slice(slash + 1) };
    }
  }
  return { scope: null, pkg: name };
}

function detectActionTyposquat(
  candidateRaw: string,
  corpus: readonly { name: string; fromRepo: boolean }[]
): TyposquatMatch | null {
  const parts = candidateRaw.trim().toLowerCase().split('/');
  const candOwner = parts[0] ?? '';
  const candRepo = parts[1] ?? '';
  if (candOwner === '' || candRepo === '') return null;
  const candBase = `${candOwner}/${candRepo}`;

  for (const entry of corpus) {
    const tParts = entry.name.toLowerCase().split('/');
    const tOwner = tParts[0] ?? '';
    const tRepo = tParts[1] ?? '';
    if (tOwner === '' || tRepo === '') continue;
    if (candBase === `${tOwner}/${tRepo}`) return null;
  }

  for (const entry of corpus) {
    const tParts = entry.name.toLowerCase().split('/');
    const tOwner = tParts[0] ?? '';
    const tRepo = tParts[1] ?? '';
    if (tOwner === '' || tRepo === '') continue;

    // Exact same repo name under a lookalike misspelled owner (e.g. actinos/checkout vs actions/checkout).
    if (candRepo === tRepo && candOwner.length >= MIN_EDIT_DISTANCE_LEN) {
      const ownerDist = damerauLevenshtein(candOwner, tOwner);
      if (ownerDist === 1) {
        return {
          ecosystem: 'github-actions',
          candidate: candidateRaw,
          target: entry.name,
          reason: 'action_owner_typosquat',
          distance: ownerDist,
          confidence: 'high',
          fromRepoCorpus: entry.fromRepo,
          detail: `action owner "${candOwner}" is edit distance 1 from "${tOwner}" for repo "${tRepo}"`,
        };
      }
    }

    // Same owner with misspelled repo name or combosquat repo name.
    if (candOwner === tOwner && candRepo.length >= MIN_EDIT_DISTANCE_LEN) {
      const repoDist = damerauLevenshtein(candRepo, tRepo);
      if (repoDist === 1) {
        return {
          ecosystem: 'github-actions',
          candidate: candidateRaw,
          target: entry.name,
          reason: 'action_repo_typosquat',
          distance: repoDist,
          confidence: 'high',
          fromRepoCorpus: entry.fromRepo,
          detail: `action repo "${candRepo}" is edit distance 1 from "${tRepo}" under owner "${tOwner}"`,
        };
      }
      for (const suffix of COMBOSQUAT_SUFFIXES) {
        if (candRepo === `${tRepo}${suffix}`) {
          return {
            ecosystem: 'github-actions',
            candidate: candidateRaw,
            target: entry.name,
            reason: 'combosquat_affix',
            distance: suffix.length,
            confidence: 'high',
            fromRepoCorpus: entry.fromRepo,
            detail: `action "${candBase}" appends combosquat suffix "${suffix}" to "${entry.name}"`,
          };
        }
      }
    }
  }
  return null;
}

/**
 * Checks a single newly added package name for typosquatting, delimiter confusion,
 * scope confusion, or malicious combosquatting against curated ecosystem corpora
 * and the repository's existing dependencies.
 */
export function detectTyposquat(
  ecosystem: LockfileEcosystem,
  candidateRaw: string,
  options: TyposquatOptions = {}
): TyposquatMatch | null {
  const candidate = normalizeName(ecosystem, candidateRaw);
  if (candidate === '' || candidate.length > MAX_COMPARE_LENGTH) return null;

  const allowSet = new Set((options.allowlist ?? []).map((item) => normalizeName(ecosystem, item)));
  if (allowSet.has(candidate)) return null;

  const legitimate = LEGITIMATE_SIBLINGS[ecosystem];
  if (legitimate.has(candidate)) return null;

  // Build deduplicated target corpus: canonical top packages + repository's existing deps.
  const targets: { name: string; norm: string; fromRepo: boolean }[] = [];
  const seenTargets = new Set<string>();
  for (const name of canonicalCorpusFor(ecosystem)) {
    const norm = normalizeName(ecosystem, name);
    if (seenTargets.has(norm)) continue;
    seenTargets.add(norm);
    targets.push({ name, norm, fromRepo: false });
  }
  for (const dep of options.existingDependencies ?? []) {
    const norm = normalizeName(ecosystem, dep);
    if (norm === '' || norm === candidate || seenTargets.has(norm)) continue;
    seenTargets.add(norm);
    targets.push({ name: dep, norm, fromRepo: true });
  }

  // Exact canonical match guard.
  if (seenTargets.has(candidate)) return null;

  if (ecosystem === 'github-actions') {
    return detectActionTyposquat(candidateRaw, targets);
  }

  const candSplit =
    ecosystem === 'npm' ? splitNpmScope(candidate) : { scope: null, pkg: candidate };

  // Official trusted npm org scopes (e.g. @types/*, @aws-sdk/*) are exempt from unscoped spoofing checks.
  const isOfficialScope = candSplit.scope !== null && KNOWN_OFFICIAL_SCOPES.has(candSplit.scope);

  // 1. Scope confusion checks (npm only).
  if (ecosystem === 'npm') {
    // Case A: Unscoped `scope-pkg` or `scope_pkg` or `scopepkg` mimicking canonical `@scope/pkg`.
    if (candSplit.scope === null) {
      const candFlat = stripDelimiters(candidate);
      for (const target of targets) {
        const tSplit = splitNpmScope(target.norm);
        if (tSplit.scope === null) continue;
        const scopeBare = tSplit.scope.slice(1);
        const dashed = `${scopeBare}-${tSplit.pkg}`;
        const underscored = `${scopeBare}_${tSplit.pkg}`;
        const flat = stripDelimiters(`${scopeBare}${tSplit.pkg}`);
        if (candidate === dashed || candidate === underscored || candFlat === flat) {
          return {
            ecosystem,
            candidate: candidateRaw,
            target: target.name,
            reason: 'scope_confusion',
            distance: 1,
            confidence: 'high',
            fromRepoCorpus: target.fromRepo,
            detail: `unscoped package "${candidateRaw}" mimics scoped package "${target.name}"`,
          };
        }
      }
    }

    // Case B: Scoped package with misspelled official scope (e.g. `@tyeps/node` vs `@types/node`).
    if (candSplit.scope !== null && !isOfficialScope) {
      for (const target of targets) {
        const tSplit = splitNpmScope(target.norm);
        if (tSplit.scope === null || tSplit.pkg !== candSplit.pkg) continue;
        const scopeDist = damerauLevenshtein(candSplit.scope.slice(1), tSplit.scope.slice(1));
        if (scopeDist === 1 && candSplit.scope.slice(1).length >= MIN_EDIT_DISTANCE_LEN) {
          return {
            ecosystem,
            candidate: candidateRaw,
            target: target.name,
            reason: 'scope_confusion',
            distance: scopeDist,
            confidence: 'high',
            fromRepoCorpus: target.fromRepo,
            detail: `scoped package "${candidateRaw}" uses a misspelled scope mimicking "${target.name}"`,
          };
        }
      }

      // Case C: Fake-official scope wrapping an unscoped popular package (`@official/lodash`, `@lodash-org/lodash`).
      const scopeBare = candSplit.scope.slice(1);
      for (const target of targets) {
        if (target.norm.startsWith('@')) continue;
        if (
          candSplit.pkg === target.norm &&
          (scopeBare === 'official' ||
            scopeBare === `${target.norm}-official` ||
            scopeBare === `${target.norm}-org` ||
            scopeBare === `${target.norm}-js`)
        ) {
          return {
            ecosystem,
            candidate: candidateRaw,
            target: target.name,
            reason: 'scope_confusion',
            distance: 1,
            confidence: 'high',
            fromRepoCorpus: target.fromRepo,
            detail: `scoped package "${candidateRaw}" wraps canonical unscoped package "${target.name}" under deceptive scope`,
          };
        }
      }
    }
  }

  // Skip remaining checks for legitimate official-scope packages unless matched above.
  if (isOfficialScope) return null;

  // 2. Delimiter confusion (e.g. `crossenv` vs `cross-env`, `lodash_es` vs `lodash-es`).
  // Note: PyPI normalizes `-`, `_`, `.` identically via PEP 503, so `normalizeName` already collapsed
  // them; stripping delimiters still catches fully removed delimiters like `scikitlearn` vs `scikit-learn`.
  const candStripped = stripDelimiters(candidate);
  if (candStripped.length >= MIN_EDIT_DISTANCE_LEN) {
    for (const target of targets) {
      if (target.norm.startsWith('@')) continue;
      const targetStripped = stripDelimiters(target.norm);
      if (candStripped === targetStripped && candidate !== target.norm) {
        return {
          ecosystem,
          candidate: candidateRaw,
          target: target.name,
          reason: 'delimiter_confusion',
          distance: 1,
          confidence: 'high',
          fromRepoCorpus: target.fromRepo,
          detail: `"${candidateRaw}" differs from "${target.name}" only by delimiter placement/removal`,
        };
      }
    }
  }

  // 3. Combosquatting affix detection (`express-official`, `lodash-auth`, `requests-sdk`, `axios-cli`).
  if (candSplit.scope === null) {
    for (const target of targets) {
      if (target.norm.startsWith('@') || target.norm.length < MIN_EDIT_DISTANCE_LEN) continue;
      for (const suffix of COMBOSQUAT_SUFFIXES) {
        if (candidate === `${target.norm}${suffix}`) {
          return {
            ecosystem,
            candidate: candidateRaw,
            target: target.name,
            reason: 'combosquat_affix',
            distance: suffix.length,
            confidence: 'high',
            fromRepoCorpus: target.fromRepo,
            detail: `"${candidateRaw}" appends combosquat suffix "${suffix}" to canonical package "${target.name}"`,
          };
        }
      }
      for (const prefix of COMBOSQUAT_PREFIXES) {
        if (candidate === `${prefix}${target.norm}`) {
          return {
            ecosystem,
            candidate: candidateRaw,
            target: target.name,
            reason: 'combosquat_affix',
            distance: prefix.length,
            confidence: 'medium',
            fromRepoCorpus: target.fromRepo,
            detail: `"${candidateRaw}" prepends combosquat prefix "${prefix}" to canonical package "${target.name}"`,
          };
        }
      }
    }
  }

  // 4. Damerau-Levenshtein edit distance check (guard short names <= 3 chars to avoid noise).
  if (candSplit.pkg.length < MIN_EDIT_DISTANCE_LEN) return null;

  let bestMatch: TyposquatMatch | null = null;
  for (const target of targets) {
    const tSplit =
      ecosystem === 'npm' ? splitNpmScope(target.norm) : { scope: null, pkg: target.norm };
    if (candSplit.scope !== tSplit.scope) continue;
    if (tSplit.pkg.length < MIN_EDIT_DISTANCE_LEN) continue;

    // Fast length-difference prune before DP.
    const lenDiff = Math.abs(candSplit.pkg.length - tSplit.pkg.length);
    const minLen = Math.min(candSplit.pkg.length, tSplit.pkg.length);
    const maxAllowedDist = minLen >= 9 && candSplit.pkg[0] === tSplit.pkg[0] ? 2 : 1;
    if (lenDiff > maxAllowedDist) continue;

    const dist = damerauLevenshtein(candSplit.pkg, tSplit.pkg);
    if (dist === 0 || dist > maxAllowedDist) continue;

    const match: TyposquatMatch = {
      ecosystem,
      candidate: candidateRaw,
      target: target.name,
      reason: 'damerau_levenshtein',
      distance: dist,
      confidence: dist === 1 ? 'high' : 'medium',
      fromRepoCorpus: target.fromRepo,
      detail: `"${candidateRaw}" is Damerau-Levenshtein distance ${String(dist)} from "${target.name}"`,
    };
    if (bestMatch === null || match.distance < bestMatch.distance) {
      bestMatch = match;
      if (dist === 1 && !target.fromRepo) break;
    }
  }

  return bestMatch;
}

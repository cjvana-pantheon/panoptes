// The package registries themselves, read for what they say of one locked version:
//
//   npm       GET /<name>/<version>: deprecated, license, scripts, gypfile, _npmUser, repository.
//             A 404 is told apart by the abbreviated packument (application/vnd.npm.install-v1+json):
//             a package whose latest is npm's `0.0.1-security` holding version was replaced for
//             security; a version it no longer lists was removed; a 404 there too is a package npm
//             does not serve (private, or never published), never called removed. GET /<name>/latest
//             names the latest version. The full packument is read only for a version new to a
//             repository, under its own larger cap.
//   crates.io GET /api/v1/crates/<name>/<version>, /api/v1/crates/<name>, and
//             /api/v1/crates/<name>/versions: every request waits the 1 req/s gap and carries an
//             identifying User-Agent (plus optional operator contact).
//   PyPI      GET /pypi/<project>/<version>/json and /pypi/<project>/json.
//
// Every answer is outside data: validated here, cut to its column's length, and stored and read
// back as untrusted. No request carries a credential, and no answer is ever executed.

import { z } from 'zod';
import { FeedTooLarge, type Fetch, readJsonWithin } from '../intel/feeds.js';

export type RegistryEcosystem = 'npm' | 'cargo' | 'pypi';
export type RegistryClass =
  'unreachable' | 'http_error' | 'too_large' | 'malformed' | 'not_found' | 'rate_limited';

export interface RegistryUrls {
  npm: string;
  crates: string;
  pypi: string;
}

export const DEFAULT_REGISTRY_URLS: RegistryUrls = Object.freeze({
  npm: 'https://registry.npmjs.org',
  crates: 'https://crates.io',
  pypi: 'https://pypi.org',
});

const MIB = 1024 * 1024;

export const REGISTRY_LIMITS = Object.freeze({
  version: 2 * MIB,
  npmAbbreviated: 32 * MIB,
  npmFull: 40 * MIB,
  crate: 8 * MIB,
  pypiProject: 32 * MIB,
});

export const REGISTRY_TIMEOUT_MS = 30_000;
export const CRATES_GAP_MS = 1_000;

export interface RegistryClient {
  fetch: Fetch;
  urls: RegistryUrls;
  userAgent: string;
  timeoutMs: number;
  cratesGapMs: number;
}

export function registryUserAgent(contact: string | undefined): string {
  return contact === undefined || contact === ''
    ? 'panoptes (self-hosted security platform)'
    : `panoptes (self-hosted security platform; contact: ${contact})`;
}

export interface VersionFacts {
  outcome: 'ok';
  deprecated: string | null;
  yanked: boolean;
  yankReason: string | null;
  removed: 'version_removed' | 'security_placeholder' | null;
  licence: string | null;
  publisher: string | null;
  /** null where the registry does not say (crates.io, PyPI). */
  installScript: boolean | null;
  repository: string | null;
  publishedAt: Date | null;
}
export type NotRun = { outcome: 'not_run'; class: RegistryClass };
export type VersionRead = VersionFacts | NotRun;

export interface RiskFacts {
  outcome: 'ok';
  publishedAt: Date | null;
  /** The release published just before this one, and what it held; null when there was none. */
  previous: { version: string; installScript: boolean | null; publisher: string | null } | null;
}
export type RiskRead = RiskFacts | NotRun;
export type LatestRead = { outcome: 'ok'; latest: string | null } | NotRun;

type Got = { ok: true; value: unknown } | NotRun;

const cratesQueue = new WeakMap<RegistryClient, Promise<number>>();

function pause(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    if (signal.aborted) {
      reject(new Error('the job was stopped'));
      return;
    }
    const timer = setTimeout(resolve, ms);
    signal.addEventListener(
      'abort',
      () => {
        clearTimeout(timer);
        reject(new Error('the job was stopped'));
      },
      { once: true }
    );
  });
}

async function cratesTurn(client: RegistryClient, signal: AbortSignal): Promise<void> {
  if (client.cratesGapMs <= 0) return;
  const previous = cratesQueue.get(client);
  const turn = (async (): Promise<number> => {
    const last = previous === undefined ? undefined : await previous.catch(() => undefined);
    const wait = last === undefined ? 0 : last + client.cratesGapMs - Date.now();
    if (wait > 0) await pause(wait, signal);
    return Date.now();
  })();
  cratesQueue.set(client, turn);
  await turn;
}

const MAX_REDIRECTS = 3;

async function getJson(
  client: RegistryClient,
  url: string,
  maxBytes: number,
  signal: AbortSignal,
  accept = 'application/json'
): Promise<Got> {
  let response: Response | undefined;
  let at = url;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    try {
      response = await client.fetch(at, {
        method: 'GET',
        headers: { accept, 'user-agent': client.userAgent },
        signal: AbortSignal.any([signal, AbortSignal.timeout(client.timeoutMs)]),
        redirect: 'manual',
      });
    } catch (error) {
      if (signal.aborted) throw error;
      return { outcome: 'not_run', class: 'unreachable' };
    }
    if (response.status < 300 || response.status >= 400) break;
    await response.body?.cancel().catch(() => undefined);
    const location = response.headers.get('location');
    let next: URL | undefined;
    try {
      next = location === null ? undefined : new URL(location, at);
    } catch {
      next = undefined;
    }
    if (next === undefined || next.origin !== new URL(at).origin || hop === MAX_REDIRECTS) {
      return { outcome: 'not_run', class: 'http_error' };
    }
    at = next.href;
  }
  if (response === undefined) return { outcome: 'not_run', class: 'http_error' };
  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    const status = response.status;
    return {
      outcome: 'not_run',
      class:
        status === 404 || status === 410
          ? 'not_found'
          : status === 429
            ? 'rate_limited'
            : 'http_error',
    };
  }
  try {
    return { ok: true, value: await readJsonWithin(response, maxBytes, 'the registry') };
  } catch (error) {
    if (signal.aborted) throw error;
    return { outcome: 'not_run', class: error instanceof FeedTooLarge ? 'too_large' : 'malformed' };
  }
}

export function kept(value: unknown, max: number): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (trimmed === '') return null;
  let text = trimmed.slice(0, max);
  const last = text.charCodeAt(text.length - 1);
  if (trimmed.length > max && last >= 0xd800 && last <= 0xdbff) text = text.slice(0, -1);
  if (!text.isWellFormed() || text.includes(String.fromCharCode(0))) return null;
  return text;
}

function dateOf(value: unknown): Date | null {
  if (typeof value !== 'string') return null;
  const at = new Date(value);
  return Number.isNaN(at.getTime()) ? null : at;
}

// npm

function npmPath(name: string): string {
  return name.startsWith('@') ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name);
}

const INSTALL_SCRIPTS = ['preinstall', 'install', 'postinstall'] as const;

const npmVersionSchema = z.object({
  version: z.string().optional(),
  deprecated: z.unknown().optional(),
  license: z.unknown().optional(),
  scripts: z.record(z.string(), z.unknown()).optional(),
  gypfile: z.unknown().optional(),
  _npmUser: z.object({ name: z.string() }).optional(),
  repository: z.unknown().optional(),
});
type NpmVersion = z.infer<typeof npmVersionSchema>;

function npmInstallScript(version: NpmVersion): boolean {
  return (
    INSTALL_SCRIPTS.some((name) => typeof version.scripts?.[name] === 'string') ||
    version.gypfile === true
  );
}

function npmLicence(value: unknown): string | null {
  if (typeof value === 'string') return kept(value, 500);
  const typed = z.object({ type: z.string() }).safeParse(value);
  return typed.success ? kept(typed.data.type, 500) : null;
}

function npmRepository(value: unknown): string | null {
  if (typeof value === 'string') return kept(value, 1_000);
  const typed = z.object({ url: z.string() }).safeParse(value);
  return typed.success ? kept(typed.data.url, 1_000) : null;
}

const abbreviatedSchema = z.object({
  'dist-tags': z.record(z.string(), z.unknown()).optional(),
  versions: z.record(z.string(), z.unknown()),
});

const EMPTY_FACTS: VersionFacts = Object.freeze({
  outcome: 'ok',
  deprecated: null,
  yanked: false,
  yankReason: null,
  removed: null,
  licence: null,
  publisher: null,
  installScript: null,
  repository: null,
  publishedAt: null,
});

function isBadPathSegment(value: string): boolean {
  return value === '' || value === '.' || value === '..' || value.includes('\0');
}

async function npmVersion(
  client: RegistryClient,
  name: string,
  version: string,
  signal: AbortSignal
): Promise<VersionRead> {
  if (isBadPathSegment(name) || isBadPathSegment(version)) {
    return { outcome: 'not_run', class: 'malformed' };
  }
  const base = client.urls.npm.replace(/\/+$/, '');
  const got = await getJson(
    client,
    `${base}/${npmPath(name)}/${encodeURIComponent(version)}`,
    REGISTRY_LIMITS.version,
    signal
  );
  if (!('ok' in got)) {
    if (got.class !== 'not_found') return got;
    const packument = await getJson(
      client,
      `${base}/${npmPath(name)}`,
      REGISTRY_LIMITS.npmAbbreviated,
      signal,
      'application/vnd.npm.install-v1+json'
    );
    if (!('ok' in packument)) return packument;
    const parsed = abbreviatedSchema.safeParse(packument.value);
    if (!parsed.success) return { outcome: 'not_run', class: 'malformed' };
    if (Object.hasOwn(parsed.data.versions, version)) {
      return { outcome: 'not_run', class: 'http_error' };
    }
    const latest = parsed.data['dist-tags']?.latest;
    return {
      ...EMPTY_FACTS,
      removed:
        typeof latest === 'string' && latest.endsWith('-security')
          ? 'security_placeholder'
          : 'version_removed',
    };
  }
  const parsed = npmVersionSchema.safeParse(got.value);
  if (!parsed.success) return { outcome: 'not_run', class: 'malformed' };
  const doc = parsed.data;
  return {
    outcome: 'ok',
    deprecated: kept(doc.deprecated, 2_000),
    yanked: false,
    yankReason: null,
    removed: null,
    licence: npmLicence(doc.license),
    publisher: kept(doc._npmUser?.name, 200),
    installScript: npmInstallScript(doc),
    repository: npmRepository(doc.repository),
    publishedAt: null,
  };
}

const npmFullSchema = z.object({
  time: z.record(z.string(), z.unknown()),
  versions: z.record(z.string(), z.unknown()),
});

function before(times: readonly { version: string; at: Date }[], at: Date): string | undefined {
  return [...times]
    .filter((entry) => entry.at.getTime() < at.getTime())
    .sort((a, b) => b.at.getTime() - a.at.getTime())[0]?.version;
}

async function npmRisk(
  client: RegistryClient,
  name: string,
  version: string,
  signal: AbortSignal
): Promise<RiskRead> {
  if (isBadPathSegment(name) || isBadPathSegment(version)) {
    return { outcome: 'not_run', class: 'malformed' };
  }
  const base = client.urls.npm.replace(/\/+$/, '');
  const got = await getJson(client, `${base}/${npmPath(name)}`, REGISTRY_LIMITS.npmFull, signal);
  if (!('ok' in got)) return got;
  const parsed = npmFullSchema.safeParse(got.value);
  if (!parsed.success) return { outcome: 'not_run', class: 'malformed' };
  const { time, versions } = parsed.data;
  const publishedAt = dateOf(time[version]);
  const times = Object.entries(time)
    .filter(([key]) => Object.hasOwn(versions, key))
    .map(([key, value]) => ({ version: key, at: dateOf(value) }))
    .filter((entry): entry is { version: string; at: Date } => entry.at !== null);
  const previous = publishedAt === null ? undefined : before(times, publishedAt);
  if (previous === undefined) return { outcome: 'ok', publishedAt, previous: null };
  const doc = npmVersionSchema.safeParse(versions[previous]);
  return {
    outcome: 'ok',
    publishedAt,
    previous: {
      version: previous,
      installScript: doc.success ? npmInstallScript(doc.data) : null,
      publisher: doc.success ? kept(doc.data._npmUser?.name, 200) : null,
    },
  };
}

// crates.io

const crateVersionSchema = z.object({
  version: z.object({
    yanked: z.boolean().optional(),
    yank_message: z.unknown().optional(),
    license: z.unknown().optional(),
    created_at: z.unknown().optional(),
    published_by: z.object({ login: z.string() }).nullish(),
    repository: z.unknown().optional(),
  }),
});

async function crateVersion(
  client: RegistryClient,
  name: string,
  version: string,
  signal: AbortSignal
): Promise<VersionRead> {
  if (isBadPathSegment(name) || isBadPathSegment(version)) {
    return { outcome: 'not_run', class: 'malformed' };
  }
  await cratesTurn(client, signal);
  const base = client.urls.crates.replace(/\/+$/, '');
  const got = await getJson(
    client,
    `${base}/api/v1/crates/${encodeURIComponent(name)}/${encodeURIComponent(version)}`,
    REGISTRY_LIMITS.version,
    signal
  );
  if (!('ok' in got)) return got;
  const parsed = crateVersionSchema.safeParse(got.value);
  if (!parsed.success) return { outcome: 'not_run', class: 'malformed' };
  const doc = parsed.data.version;
  const yanked = doc.yanked === true;
  return {
    outcome: 'ok',
    deprecated: null,
    yanked,
    yankReason: yanked ? kept(doc.yank_message, 2_000) : null,
    removed: null,
    licence: kept(doc.license, 500),
    publisher: kept(doc.published_by?.login, 200),
    installScript: null,
    repository: kept(doc.repository, 1_000),
    publishedAt: dateOf(doc.created_at),
  };
}

const crateVersionsSchema = z.object({
  versions: z.array(
    z.object({
      num: z.string(),
      created_at: z.unknown(),
      published_by: z.object({ login: z.string() }).nullish(),
    })
  ),
});

async function crateRisk(
  client: RegistryClient,
  name: string,
  version: string,
  signal: AbortSignal
): Promise<RiskRead> {
  if (isBadPathSegment(name) || isBadPathSegment(version)) {
    return { outcome: 'not_run', class: 'malformed' };
  }
  await cratesTurn(client, signal);
  const base = client.urls.crates.replace(/\/+$/, '');
  const got = await getJson(
    client,
    `${base}/api/v1/crates/${encodeURIComponent(name)}/versions?per_page=100&sort=date`,
    REGISTRY_LIMITS.crate,
    signal
  );
  if (!('ok' in got)) return got;
  const parsed = crateVersionsSchema.safeParse(got.value);
  if (!parsed.success) return { outcome: 'not_run', class: 'malformed' };
  const listed = parsed.data.versions.map((entry) => ({
    version: entry.num,
    at: dateOf(entry.created_at),
    publisher: kept(entry.published_by?.login, 200),
  }));
  const mine = listed.find((entry) => entry.version === version);
  const publishedAt = mine?.at ?? null;
  const times = listed.filter(
    (entry): entry is (typeof listed)[number] & { at: Date } => entry.at !== null
  );
  const previous = publishedAt === null ? undefined : before(times, publishedAt);
  const prior = listed.find((entry) => entry.version === previous);
  return {
    outcome: 'ok',
    publishedAt,
    previous:
      prior === undefined
        ? null
        : { version: prior.version, installScript: null, publisher: prior.publisher },
  };
}

// PyPI

const pypiReleaseSchema = z.object({
  info: z.object({
    yanked: z.boolean().optional(),
    yanked_reason: z.unknown().optional(),
    license: z.unknown().optional(),
    license_expression: z.unknown().optional(),
    classifiers: z.array(z.unknown()).optional(),
    project_urls: z.record(z.string(), z.unknown()).nullish(),
    home_page: z.unknown().optional(),
  }),
  urls: z.array(z.object({ upload_time_iso_8601: z.unknown().optional() })).optional(),
});

const LICENSE_CLASSIFIER = 'License :: OSI Approved :: ';

function pypiLicence(info: z.infer<typeof pypiReleaseSchema>['info']): string | null {
  const expression = kept(info.license_expression, 500);
  if (expression !== null) return expression;
  const license = kept(info.license, 500);
  if (license !== null && license.length <= 100 && !license.includes(String.fromCharCode(10))) {
    return license;
  }
  for (const classifier of info.classifiers ?? []) {
    if (typeof classifier === 'string' && classifier.startsWith(LICENSE_CLASSIFIER)) {
      return kept(classifier.slice(LICENSE_CLASSIFIER.length), 500);
    }
  }
  return null;
}

function pypiRepository(info: z.infer<typeof pypiReleaseSchema>['info']): string | null {
  const urls = [...Object.values(info.project_urls ?? {}), info.home_page];
  const github = urls.find(
    (url): url is string => typeof url === 'string' && /^https:\/\/github\.com\//i.test(url)
  );
  return kept(github, 1_000);
}

const pypiProjectSchema = z.object({ info: z.object({ version: z.unknown().optional() }) });

async function pypiVersion(
  client: RegistryClient,
  name: string,
  version: string,
  signal: AbortSignal
): Promise<VersionRead> {
  if (isBadPathSegment(name) || isBadPathSegment(version)) {
    return { outcome: 'not_run', class: 'malformed' };
  }
  const base = client.urls.pypi.replace(/\/+$/, '');
  const project = encodeURIComponent(name);
  const got = await getJson(
    client,
    `${base}/pypi/${project}/${encodeURIComponent(version)}/json`,
    REGISTRY_LIMITS.version,
    signal
  );
  if (!('ok' in got)) {
    if (got.class !== 'not_found') return got;
    const whole = await getJson(
      client,
      `${base}/pypi/${project}/json`,
      REGISTRY_LIMITS.pypiProject,
      signal
    );
    if (!('ok' in whole)) return whole;
    return pypiProjectSchema.safeParse(whole.value).success
      ? { ...EMPTY_FACTS, removed: 'version_removed' }
      : { outcome: 'not_run', class: 'malformed' };
  }
  const parsed = pypiReleaseSchema.safeParse(got.value);
  if (!parsed.success) return { outcome: 'not_run', class: 'malformed' };
  const { info, urls } = parsed.data;
  const uploads = (urls ?? [])
    .map((file) => dateOf(file.upload_time_iso_8601))
    .filter((at): at is Date => at !== null)
    .sort((a, b) => a.getTime() - b.getTime());
  const yanked = info.yanked === true;
  return {
    outcome: 'ok',
    deprecated: null,
    yanked,
    yankReason: yanked ? kept(info.yanked_reason, 2_000) : null,
    removed: null,
    licence: pypiLicence(info),
    publisher: null,
    installScript: null,
    repository: pypiRepository(info),
    publishedAt: uploads[0] ?? null,
  };
}

export function readVersion(
  client: RegistryClient,
  ecosystem: RegistryEcosystem,
  name: string,
  version: string,
  signal: AbortSignal
): Promise<VersionRead> {
  if (ecosystem === 'npm') return npmVersion(client, name, version, signal);
  if (ecosystem === 'cargo') return crateVersion(client, name, version, signal);
  return pypiVersion(client, name, version, signal);
}

export function readRisk(
  client: RegistryClient,
  ecosystem: Exclude<RegistryEcosystem, 'pypi'>,
  name: string,
  version: string,
  signal: AbortSignal
): Promise<RiskRead> {
  return ecosystem === 'npm'
    ? npmRisk(client, name, version, signal)
    : crateRisk(client, name, version, signal);
}

const crateSchema = z.object({
  crate: z.object({
    max_stable_version: z.unknown().optional(),
    max_version: z.unknown().optional(),
  }),
});

export async function readLatest(
  client: RegistryClient,
  ecosystem: RegistryEcosystem,
  name: string,
  signal: AbortSignal
): Promise<LatestRead> {
  if (ecosystem === 'npm') {
    const base = client.urls.npm.replace(/\/+$/, '');
    const got = await getJson(
      client,
      `${base}/${npmPath(name)}/latest`,
      REGISTRY_LIMITS.version,
      signal
    );
    if (!('ok' in got)) return got;
    const parsed = npmVersionSchema.safeParse(got.value);
    return parsed.success
      ? { outcome: 'ok', latest: kept(parsed.data.version, 500) }
      : { outcome: 'not_run', class: 'malformed' };
  }
  if (ecosystem === 'cargo') {
    await cratesTurn(client, signal);
    const base = client.urls.crates.replace(/\/+$/, '');
    const got = await getJson(
      client,
      `${base}/api/v1/crates/${encodeURIComponent(name)}`,
      REGISTRY_LIMITS.crate,
      signal
    );
    if (!('ok' in got)) return got;
    const parsed = crateSchema.safeParse(got.value);
    if (!parsed.success) return { outcome: 'not_run', class: 'malformed' };
    return {
      outcome: 'ok',
      latest:
        kept(parsed.data.crate.max_stable_version, 500) ?? kept(parsed.data.crate.max_version, 500),
    };
  }
  const base = client.urls.pypi.replace(/\/+$/, '');
  const got = await getJson(
    client,
    `${base}/pypi/${encodeURIComponent(name)}/json`,
    REGISTRY_LIMITS.pypiProject,
    signal
  );
  if (!('ok' in got)) return got;
  const parsed = pypiProjectSchema.safeParse(got.value);
  return parsed.success
    ? { outcome: 'ok', latest: kept(parsed.data.info.version, 500) }
    : { outcome: 'not_run', class: 'malformed' };
}

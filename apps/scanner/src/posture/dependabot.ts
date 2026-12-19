// The `dependabot.check` job: one repository on github.com, checked through the GitHub REST API
// (API version 2022-11-28, sent in X-GitHub-Api-Version) with the scanner's read-only token, read
// from its file when the job starts and never kept. Each check
// passes, fails or could not run; each failed check is one finding (source `posture`, rule
// `dependabot:<check>`, on `repo:<name>`), and a check that passes closes its finding as fixed. A
// check that could not run (no token, a permission missing, an answer the platform cannot read)
// files nothing and closes nothing, and the job's result names it (`not_run_<check>`).
//
// Endpoints and the fine-grained token permission each needs (GitHub's docs, read 2026-12-10):
// - GET /repos/{o}/{r}: Metadata read. The default branch, and `permissions.admin` when present.
// - GET /repos/{o}/{r}/vulnerability-alerts: Administration read. 204 enabled, 404 disabled.
// - GET /repos/{o}/{r}/automated-security-fixes: Administration read. 200 {enabled, paused}, 404
//   not enabled.
// - GET /repos/{o}/{r}/contents/.github/dependabot.yml (or .yaml) with the raw media type, on the
//   default branch (the one Dependabot reads its config from): Contents read. 404 no file.
// - GET /repos/{o}/{r}/dependabot/alerts?state=open&per_page=100, paged by the Link header's
//   next: Dependabot alerts read.
// - GET /repos/{o}/{r}/pulls?state=open&base=main&per_page=100&page=N: Pull requests read.
// Both Administration endpoints answer 404 for "off". A token that can read the repository but is
// not an admin of it (permissions.admin false) is not asked them: its 404 would not say "off". A
// 401 or 403 means the permission is missing; any other answer, a timeout or a redirect (the
// token is only ever sent to the API host) means the check could not run.

import {
  fileFinding,
  githubRepoOf,
  repoNameSchema,
  repositoryAsset,
  setStatus,
  storableText,
} from '@panoptes/capabilities';
import { type Severity, fingerprint } from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { z } from 'zod';
import { parse as parseYaml } from 'yaml';
import { closeFinding, cutText } from '../close.js';
import {
  COMMENT_SUPPRESSION_GONE,
  evaluateSuppression,
  isFixtureManifestPath,
  loadActiveSuppressions,
  readPriorSuppressionState,
  recordSuppressionHits,
} from '../code/suppressions.js';
import { isContainerFileName } from '../inventory/parse.js';

export { isFixtureManifestPath };
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';
import {
  GITHUB_SETTINGS,
  GITHUB_SETTINGS_CHECKS,
  type GithubSettingsCheck,
  type SettingsOutcome,
  checkGithubSettings,
} from './settings.js';

export type Fetch = typeof fetch;

/** A match the desk itself made between an advisory and a package of a repository. */
export interface PlatformMatch {
  ecosystem: string;
  package: string;
  state: string;
  versions: Record<string, unknown>;
  key: string;
  identifiers: unknown[];
}

export interface DependabotConfig {
  /** The read-only GitHub token, read when a job starts; undefined when there is none. */
  token: () => Promise<string | undefined>;
  /** The GitHub REST API base, https://api.github.com unless a test names a stand-in. */
  apiUrl: string;
  /**
   * The desk's own open, awaiting and suppressed advisory matches for a repository. The desk
   * has no advisory matching yet, so the service passes none and the two cross-checks do not
   * run: they file nothing and close nothing.
   */
  matches?: (db: Sql, repoId: string) => Promise<PlatformMatch[]>;
  fetch?: Fetch;
  now?: () => Date;
}

/** A PyPI name as PEP 503 compares it. */
function normalisedName(_ecosystem: 'pypi', name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, '-');
}

export const DEFAULT_GITHUB_API_URL = 'https://api.github.com';
export const GITHUB_API_VERSION = '2022-11-28';
export const GITHUB_TIMEOUT_MS = 30_000;
/** The largest answer read. */
const ANSWER_MAX_CHARACTERS = 10 * 1024 * 1024;
/** Paging caps: alerts 100 per page, pull requests 100 per page. */
const ALERT_PAGES_MAX = 50;
const PULL_PAGES_MAX = 10;
/** How many items a finding's evidence lists. */
const SAMPLE_MAX = 50;

// A dependabot.yml is repository content: anyone who can push to the default branch writes it.
// The check reads it only within these bounds, and says it did not run past them.
/** The largest dependabot.yml the check parses, in characters. */
export const CONFIG_MAX_CHARACTERS = 256 * 1024;
/** The most directory patterns (every `directory` and `directories` value) one file may hold. */
export const CONFIG_MAX_PATTERNS = 2_000;
/** A directory pattern of this many characters or more is over the bound. */
export const PATTERN_MAX_CHARACTERS = 1_000;
/** The most path segments one coverage check compares, over all patterns and folders. */
export const COVERAGE_MAX_STEPS = 5_000_000;
/** Why a check did not run on a file over the size, pattern count or pattern length bound. */
export const CONFIG_TOO_LARGE = 'the Dependabot configuration is larger than the check reads';
/** Why the coverage check did not run when comparing would pass COVERAGE_MAX_STEPS. */
export const COVERAGE_TOO_LARGE =
  'the Dependabot configuration has more patterns than the check compares with the inventory';

export const DEPENDABOT_CHECKS = [
  'alerts_enabled',
  'security_updates',
  'config_parses',
  'manifests_covered',
  'alerts_not_matched',
  'matches_not_alerted',
  'prs_against_main',
] as const;
export type DependabotCheck = (typeof DEPENDABOT_CHECKS)[number];

interface CheckDefinition {
  severity: 'high' | 'medium' | 'low';
  title: string;
  description: string;
  remediation: string;
}

const CHECKS: Readonly<Record<DependabotCheck, CheckDefinition>> = {
  alerts_enabled: {
    severity: 'high',
    title: 'Dependabot alerts are turned off',
    description: 'GitHub does not raise alerts for vulnerable dependencies of this repository.',
    remediation: 'Turn on Dependabot alerts in the repository settings (Code security).',
  },
  security_updates: {
    severity: 'medium',
    title: 'Dependabot security updates are off or paused',
    description:
      'Dependabot does not open pull requests that fix vulnerable dependencies of this repository.',
    remediation: 'Turn on Dependabot security updates in the repository settings (Code security).',
  },
  config_parses: {
    severity: 'medium',
    title: '.github/dependabot.yml is missing or does not parse',
    description:
      'The Dependabot configuration on the default branch is missing, is not YAML, or is not ' +
      'version 2 with a list of updates, each naming a package-ecosystem and a directory.',
    remediation: 'Add or fix .github/dependabot.yml on the default branch.',
  },
  manifests_covered: {
    severity: 'medium',
    title: 'Manifest directories without a Dependabot entry',
    description:
      'Directories where the inventory found a lockfile, a workflow or a Dockerfile are not ' +
      'covered by any updates entry of the matching package-ecosystem.',
    remediation:
      'Add an updates entry (or a directories pattern) of the right package-ecosystem for each ' +
      'directory the evidence lists.',
  },
  alerts_not_matched: {
    severity: 'medium',
    title: 'Open Dependabot alerts the platform does not match',
    description:
      'Dependabot reports open alerts for packages the platform inventories, and the platform ' +
      'holds no match for the same package and advisory.',
    remediation:
      'Check whether the inventory reads the manifest the alert names, and whether the advisory ' +
      'is in OSV; sync and match the repository again.',
  },
  matches_not_alerted: {
    severity: 'low',
    title: 'Platform matches Dependabot does not alert on',
    description:
      'The platform matches an advisory against a package on the default branch, and Dependabot ' +
      'has no open alert for the same package and advisory.',
    remediation:
      'Check whether Dependabot reads the manifest, and whether the advisory applies; if it does, ' +
      'fix the dependency.',
  },
  prs_against_main: {
    severity: 'low',
    title: 'Open Dependabot pull requests against main',
    description:
      'Dependabot has pull requests open against main. Work lands on staging, so these are ' +
      'closed rather than merged, and the fix they carry is lost.',
    remediation:
      'Set target-branch: staging on every updates entry, and close the pull requests against ' +
      'main.',
  },
};

type Outcome =
  | { result: 'passed' }
  | { result: 'failed'; evidence: Record<string, unknown> }
  | { result: 'not_run'; reason: string };

const payloadSchema = z.object({ repo: repoNameSchema });

const repoRowSchema = z.object({
  id: z.guid(),
  name: z.string(),
  url: z.string(),
  branches: z.array(z.string()),
  enabled: z.boolean(),
  sync_state: z.record(z.string(), z.unknown()),
  match_state: z.record(z.string(), z.unknown()),
});

const commitOf = z.object({ commit: z.string() });

/**
 * Why the cross-checks cannot run yet, or undefined when they can: every watched branch the
 * alerts are compared with (the default branch when it is watched, else all of them) must have a
 * finished sync, and an advisory match that read that sync's commit. A Dependabot check queued
 * beside a sync runs after the match (it has the lower priority), but a sync or match that retries
 * can still leave the match behind; the cross-check then says so instead of filing a result.
 */
export function crossCheckBlocker(
  repo: {
    branches: readonly string[];
    sync_state: Record<string, unknown>;
    match_state: Record<string, unknown>;
  },
  defaultBranch: string
): string | undefined {
  const branches = repo.branches.includes(defaultBranch) ? [defaultBranch] : repo.branches;
  for (const branch of branches) {
    const synced = commitOf.safeParse(repo.sync_state[branch]);
    if (!synced.success) return 'no inventory sync of the branch has finished';
    const matched = commitOf.safeParse(repo.match_state[branch]);
    if (!matched.success || matched.data.commit !== synced.data.commit) {
      return 'no advisory match has run for the commit the inventory holds';
    }
  }
  return undefined;
}

const repoAnswerSchema = z.object({
  default_branch: z.string(),
  permissions: z.object({ admin: z.boolean() }).loose().optional(),
});

const securityFixesSchema = z.object({ enabled: z.boolean(), paused: z.boolean() });

const configSchema = z.object({
  version: z.literal(2),
  updates: z
    .array(
      z
        .object({
          'package-ecosystem': z.string(),
          directory: z.string().optional(),
          directories: z.array(z.string()).optional(),
        })
        .loose()
        .refine((entry) => entry.directory !== undefined || entry.directories !== undefined)
    )
    .min(1),
});
type DependabotConfigFile = z.infer<typeof configSchema>;

const alertSchema = z.object({
  number: z.int(),
  dependency: z.object({
    package: z.object({ ecosystem: z.string(), name: z.string() }),
    manifest_path: z.string().optional(),
  }),
  security_advisory: z.object({
    ghsa_id: z.string(),
    cve_id: z.string().nullable().optional(),
    identifiers: z.array(z.object({ value: z.string() })).optional(),
  }),
});
type Alert = z.infer<typeof alertSchema>;

const pullSchema = z.object({
  number: z.int(),
  user: z.object({ login: z.string() }).nullable(),
  base: z.object({ ref: z.string() }),
});

/** Dependabot's ecosystem names, as the platform's inventory names them. */
const ALERT_ECOSYSTEMS: Readonly<Record<string, string>> = {
  npm: 'npm',
  pip: 'pypi',
  rust: 'cargo',
  actions: 'github_actions',
};

interface Answer {
  status: number;
  text: string;
  link: string | null;
}

/** Normalises a dependabot.yml directory: a leading `/`, no trailing `/` (but `/` itself). */
function normalDirectory(directory: string): string {
  const withSlash = directory.startsWith('/') ? directory : `/${directory}`;
  const trimmed = withSlash.replace(/\/+$/, '');
  return trimmed === '' ? '/' : trimmed.replace(/\/{2,}/g, '/');
}

/**
 * Whether a dependabot.yml directory (or a `directories` pattern, where `*` matches within one
 * segment and `**` any number of segments) covers `directory`.
 */
export function directoryCovers(pattern: string, directory: string, steps?: Steps): boolean {
  const normal = normalDirectory(pattern);
  steps?.spend(1);
  if (!normal.includes('*')) return normal === directory;
  // No regular expression is built from the pattern, which is repository content: the folder's
  // names are walked once per pattern segment, so the work is segments times names and no more.
  const wanted = normal.split('/');
  const names = directory.split('/');
  // reach[n]: the pattern segments read so far cover exactly the first n names.
  let reach = new Array<boolean>(names.length + 1).fill(false);
  reach[0] = true;
  for (const segment of wanted) {
    steps?.spend(names.length + 1);
    const next = new Array<boolean>(names.length + 1).fill(false);
    if (segment === '**') {
      // One or more whole names, whatever they are.
      let open = false;
      for (let n = 0; n <= names.length; n += 1) {
        if (open) next[n] = true;
        if (reach[n] === true) open = true;
      }
    } else {
      const pieces = segment.split('*');
      for (let n = 0; n < names.length; n += 1) {
        if (reach[n] === true && segmentCovers(pieces, names[n] ?? '')) next[n + 1] = true;
      }
    }
    reach = next;
  }
  return reach[names.length] === true;
}

/**
 * Whether one pattern segment, split at its `*`s, covers one folder name: each `*` stands for any
 * run of characters and the pieces between are literal, found left to right.
 */
function segmentCovers(pieces: readonly string[], name: string): boolean {
  const first = pieces[0] ?? '';
  if (pieces.length === 1) return first === name;
  const last = pieces[pieces.length - 1] ?? '';
  if (name.length < first.length + last.length) return false;
  if (!name.startsWith(first) || !name.endsWith(last)) return false;
  const end = name.length - last.length;
  let from = first.length;
  for (let index = 1; index < pieces.length - 1; index += 1) {
    const piece = pieces[index] ?? '';
    const found = name.indexOf(piece, from);
    if (found < 0 || found + piece.length > end) return false;
    from = found + piece.length;
  }
  return true;
}

/** Counts the path segments a coverage check compares. */
export interface Steps {
  spend(count: number): void;
}

/** Thrown when a coverage check would compare more than its bound. */
class CoverageTooLarge extends Error {}

function stepsUpTo(max: number): Steps {
  let used = 0;
  return {
    spend(count) {
      used += count;
      if (used > max) throw new CoverageTooLarge(COVERAGE_TOO_LARGE);
    },
  };
}

/**
 * The directories that need a Dependabot entry, by the inventory file each was found in, with the
 * package-ecosystem values that cover it: npm for pnpm-lock.yaml and package-lock.json (the root
 * entry covers a pnpm workspace's packages, which share its lockfile), cargo, pip (and uv for
 * uv.lock), deno, github-actions at `/` for the workflows, docker for the directory of a Dockerfile
 * or Containerfile (isContainerFileName).
 */
export function requiredDirectories(
  sourcePaths: readonly string[]
): { ecosystems: string[]; directory: string }[] {
  const required = new Map<string, { ecosystems: string[]; directory: string }>();
  for (const sourcePath of sourcePaths) {
    const slash = sourcePath.lastIndexOf('/');
    const base = sourcePath.slice(slash + 1);
    const directory = normalDirectory(slash < 0 ? '/' : sourcePath.slice(0, slash));
    let ecosystems: string[] | undefined;
    let where = directory;
    if (base === 'pnpm-lock.yaml' || base === 'package-lock.json') ecosystems = ['npm'];
    else if (base === 'Cargo.lock') ecosystems = ['cargo'];
    else if (base === 'uv.lock') ecosystems = ['uv', 'pip'];
    else if (base === 'poetry.lock' || /^requirements.*\.txt$/.test(base)) ecosystems = ['pip'];
    else if (base === 'deno.lock') ecosystems = ['deno'];
    else if (/^\.github\/workflows\/[^/]+\.ya?ml$/.test(sourcePath)) {
      ecosystems = ['github-actions'];
      where = '/';
    } else if (isContainerFileName(base)) ecosystems = ['docker'];
    if (ecosystems === undefined) continue;
    required.set(JSON.stringify([ecosystems, where]), { ecosystems, directory: where });
  }
  return [...required.values()].sort((a, b) => a.directory.localeCompare(b.directory));
}

/** Every directory pattern of one updates entry. */
function patternsOf(entry: DependabotConfigFile['updates'][number]): string[] {
  return [
    ...(entry.directories ?? []),
    ...(entry.directory === undefined ? [] : [entry.directory]),
  ];
}

/**
 * The directories `required` lists that no entry of `config` covers. Throws CoverageTooLarge once
 * the comparison passes `maxSteps` path segments, so a file full of deep patterns cannot hold the
 * scanner: the caller then says the check did not run.
 */
export function uncoveredDirectories(
  config: DependabotConfigFile,
  required: readonly { ecosystems: string[]; directory: string }[],
  maxSteps = COVERAGE_MAX_STEPS
): string[] {
  const steps = stepsUpTo(maxSteps);
  const uncovered: string[] = [];
  for (const need of required) {
    const covered = config.updates.some(
      (entry) =>
        need.ecosystems.includes(entry['package-ecosystem']) &&
        patternsOf(entry).some((pattern) => directoryCovers(pattern, need.directory, steps))
    );
    if (!covered) uncovered.push(`${need.ecosystems[0] ?? ''}:${need.directory}`);
  }
  return uncovered;
}

/** Whether a parsed config is within the pattern count and pattern length the check reads. */
function withinBounds(config: DependabotConfigFile): boolean {
  let patterns = 0;
  for (const entry of config.updates) {
    for (const pattern of patternsOf(entry)) {
      patterns += 1;
      if (patterns > CONFIG_MAX_PATTERNS || pattern.length >= PATTERN_MAX_CHARACTERS) return false;
    }
  }
  return true;
}

/** The next page's URL from a Link header, when it is on the API host. */
function nextLink(link: string | null, apiUrl: string): string | undefined {
  if (link === null) return undefined;
  for (const part of link.split(',')) {
    const match = /<([^>]+)>\s*;\s*rel="next"/.exec(part);
    if (match?.[1] !== undefined && match[1].startsWith(`${apiUrl}/`)) return match[1];
  }
  return undefined;
}

function cut(text: string, max: number): string {
  let kept = text.slice(0, max);
  const last = kept.charCodeAt(kept.length - 1);
  if (text.length > max && last >= 0xd800 && last <= 0xdbff) kept = kept.slice(0, -1);
  return storableText(kept);
}

const platformMatchSchema = z.object({
  ecosystem: z.string(),
  package: z.string(),
  state: z.string(),
  versions: z.record(z.string(), z.unknown()),
  key: z.string(),
  identifiers: z.array(z.unknown()),
});

export function dependabotCheck(config: DependabotConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  const fetcher = config.fetch ?? fetch;
  const apiUrl = config.apiUrl.replace(/\/+$/, '');
  return async (job, ctx) => {
    const { repo: name } = readPayload(job.payload.text, payloadSchema);
    const found = await ctx.db`
      select id, name, url, branches, enabled, sync_state, match_state from repos
      where name = ${name}`;
    if (found[0] === undefined) return { skipped: 1 };
    const repo = repoRowSchema.parse(found[0]);
    const github = githubRepoOf(repo.url);
    if (!repo.enabled || github === undefined) return { skipped: 1 };
    // Read for this run only. A file that cannot be used fails the job with a fixed message.
    const token = await config.token();
    const base = `${apiUrl}/repos/${encodeURIComponent(github.owner)}/${encodeURIComponent(github.name)}`;

    let requests = 0;
    const ask = async (url: string, accept = 'application/vnd.github+json'): Promise<Answer> => {
      requests += 1;
      try {
        const response = await fetcher(url, {
          headers: {
            Accept: accept,
            Authorization: `Bearer ${token ?? ''}`,
            'X-GitHub-Api-Version': GITHUB_API_VERSION,
            'User-Agent': 'panoptes',
          },
          signal: AbortSignal.any([ctx.signal, AbortSignal.timeout(GITHUB_TIMEOUT_MS)]),
          redirect: 'manual',
        });
        const stated = Number(response.headers.get('content-length') ?? Number.NaN);
        if (Number.isFinite(stated) && stated > ANSWER_MAX_CHARACTERS * 4) {
          await response.body?.cancel().catch(() => undefined);
          return { status: 0, text: '', link: response.headers.get('link') };
        }
        let text = '';
        let tooLarge = false;
        if (response.body === null) {
          text = await response.text();
          if (text.length > ANSWER_MAX_CHARACTERS) tooLarge = true;
        } else {
          const reader = response.body.getReader();
          const decoder = new TextDecoder();
          let byteCount = 0;
          const maxBytes = ANSWER_MAX_CHARACTERS * 4;
          try {
            for (;;) {
              const result: { done: boolean; value?: unknown } = await reader.read();
              if (result.done) break;
              if (!(result.value instanceof Uint8Array)) continue;
              byteCount += result.value.byteLength;
              if (byteCount > maxBytes) {
                tooLarge = true;
                await reader.cancel().catch(() => undefined);
                break;
              }
              text += decoder.decode(result.value, { stream: true });
              if (text.length > ANSWER_MAX_CHARACTERS) {
                tooLarge = true;
                await reader.cancel().catch(() => undefined);
                break;
              }
            }
            if (!tooLarge) {
              text += decoder.decode();
              if (text.length > ANSWER_MAX_CHARACTERS) tooLarge = true;
            }
          } finally {
            reader.releaseLock();
          }
        }
        return {
          status: tooLarge ? 0 : response.status,
          text: tooLarge ? '' : text,
          link: response.headers.get('link'),
        };
      } catch {
        if (ctx.signal.aborted) throw new Error('the check was stopped');
        return { status: 0, text: '', link: null };
      }
    };
    const json = (answer: Answer): unknown => {
      try {
        const value: unknown = JSON.parse(answer.text);
        return value;
      } catch {
        return undefined;
      }
    };
    const missingPermission = (status: number): boolean => status === 401 || status === 403;

    const outcomes = new Map<DependabotCheck, Outcome>();
    let settings = new Map<GithubSettingsCheck, SettingsOutcome>();
    const notRunAll = (reason: string): void => {
      for (const check of DEPENDABOT_CHECKS) {
        if (!outcomes.has(check)) outcomes.set(check, { result: 'not_run', reason });
      }
      for (const check of GITHUB_SETTINGS_CHECKS) {
        if (!settings.has(check)) settings.set(check, { result: 'not_run', reason });
      }
    };
    let alertsOpen = 0;

    if (token === undefined || token === '') {
      notRunAll('no GitHub token is configured');
    } else {
      const answer = await ask(base);
      const repoAnswer =
        answer.status === 200 ? repoAnswerSchema.safeParse(json(answer)) : undefined;
      if (repoAnswer === undefined || !repoAnswer.success) {
        notRunAll(
          missingPermission(answer.status) || answer.status === 404
            ? 'the token cannot read the repository'
            : 'the repository could not be read'
        );
      } else {
        const defaultBranch = repoAnswer.data.default_branch;
        const admin = repoAnswer.data.permissions?.admin;

        // The repository's settings (settings.ts): branch protection and rulesets, Actions,
        // deploy keys, visibility, secret scanning and outside collaborators.
        settings = await checkGithubSettings({
          ask,
          base,
          repo: json(answer),
          branches: repo.branches,
        });

        // Alerts enabled and security updates: Administration read.
        if (admin === false) {
          const reason = 'the token is not an admin of the repository';
          outcomes.set('alerts_enabled', { result: 'not_run', reason });
          outcomes.set('security_updates', { result: 'not_run', reason });
        } else {
          const alerts = await ask(`${base}/vulnerability-alerts`);
          outcomes.set(
            'alerts_enabled',
            alerts.status === 204
              ? { result: 'passed' }
              : alerts.status === 404
                ? { result: 'failed', evidence: { status: 'disabled' } }
                : { result: 'not_run', reason: `GitHub answered ${alerts.status}` }
          );
          const fixes = await ask(`${base}/automated-security-fixes`);
          const parsed =
            fixes.status === 200 ? securityFixesSchema.safeParse(json(fixes)) : undefined;
          outcomes.set(
            'security_updates',
            parsed?.success === true
              ? parsed.data.enabled && !parsed.data.paused
                ? { result: 'passed' }
                : {
                    result: 'failed',
                    evidence: { enabled: parsed.data.enabled, paused: parsed.data.paused },
                  }
              : fixes.status === 404
                ? { result: 'failed', evidence: { enabled: false, paused: false } }
                : { result: 'not_run', reason: `GitHub answered ${fixes.status}` }
          );
        }

        // The config on the default branch.
        let dependabotConfig: DependabotConfigFile | undefined;
        let configPath = '.github/dependabot.yml';
        let configAnswer = await ask(
          `${base}/contents/.github/dependabot.yml?ref=${encodeURIComponent(defaultBranch)}`,
          'application/vnd.github.raw+json'
        );
        if (configAnswer.status === 404) {
          configPath = '.github/dependabot.yaml';
          configAnswer = await ask(
            `${base}/contents/.github/dependabot.yaml?ref=${encodeURIComponent(defaultBranch)}`,
            'application/vnd.github.raw+json'
          );
        }
        if (configAnswer.status === 200 && configAnswer.text.length > CONFIG_MAX_CHARACTERS) {
          // Not parsed at all: the file is repository content, and parsing is not free.
          outcomes.set('config_parses', { result: 'not_run', reason: CONFIG_TOO_LARGE });
        } else if (configAnswer.status === 200) {
          let document: unknown;
          let readable = true;
          try {
            document = parseYaml(configAnswer.text, {
              maxAliasCount: 100,
              uniqueKeys: false,
              prettyErrors: false,
              logLevel: 'silent',
            });
          } catch {
            readable = false;
          }
          const parsed = readable ? configSchema.safeParse(document) : undefined;
          if (parsed?.success === true && !withinBounds(parsed.data)) {
            outcomes.set('config_parses', { result: 'not_run', reason: CONFIG_TOO_LARGE });
          } else if (parsed?.success === true) {
            dependabotConfig = parsed.data;
            outcomes.set('config_parses', { result: 'passed' });
          } else {
            outcomes.set('config_parses', {
              result: 'failed',
              evidence: { path: configPath, problem: readable ? 'not_dependabot_v2' : 'not_yaml' },
            });
          }
        } else if (configAnswer.status === 404) {
          outcomes.set('config_parses', {
            result: 'failed',
            evidence: { path: '.github/dependabot.yml', problem: 'missing', branch: defaultBranch },
          });
        } else {
          outcomes.set('config_parses', {
            result: 'not_run',
            reason: `GitHub answered ${configAnswer.status}`,
          });
        }

        // Coverage of the manifest directories the inventory found on staging (or the default
        // branch), with a complete sync of that branch.
        const coverageBranch = repo.branches.includes('staging')
          ? 'staging'
          : repo.branches.includes(defaultBranch)
            ? defaultBranch
            : undefined;
        const syncState = z
          .object({ complete: z.boolean() })
          .safeParse(coverageBranch === undefined ? undefined : repo.sync_state[coverageBranch]);
        const configOutcome = outcomes.get('config_parses');
        if (coverageBranch === undefined || !syncState.success || !syncState.data.complete) {
          outcomes.set('manifests_covered', {
            result: 'not_run',
            reason: 'no complete inventory of staging or the default branch',
          });
        } else if (configOutcome?.result === 'not_run') {
          outcomes.set('manifests_covered', { result: 'not_run', reason: configOutcome.reason });
        } else {
          const rows = await ctx.db<{ source_path: string }[]>`
            select distinct source_path from inventory_items
            where repo_id = ${repo.id} and branch = ${coverageBranch}
              and kind in ('dependency', 'action', 'image')`;
          const required = requiredDirectories(rows.map((row) => row.source_path));
          let uncovered: string[] | undefined;
          try {
            uncovered =
              dependabotConfig === undefined
                ? required.map((need) => `${need.ecosystems[0] ?? ''}:${need.directory}`)
                : uncoveredDirectories(dependabotConfig, required);
          } catch (error) {
            if (!(error instanceof CoverageTooLarge)) throw error;
          }
          outcomes.set(
            'manifests_covered',
            uncovered === undefined
              ? { result: 'not_run', reason: COVERAGE_TOO_LARGE }
              : uncovered.length === 0
                ? { result: 'passed' }
                : {
                    result: 'failed',
                    evidence: {
                      branch: coverageBranch,
                      uncovered: uncovered.length,
                      directories: uncovered.slice(0, SAMPLE_MAX).map((text) => cut(text, 300)),
                    },
                  }
          );
        }

        // Open alerts against the platform's own matches, both ways.
        const alertsOutcome = outcomes.get('alerts_enabled');
        const blocker = crossCheckBlocker(repo, defaultBranch);
        const readMatches = config.matches;
        if (readMatches === undefined) {
          const reason = 'the desk does not match advisories yet';
          outcomes.set('alerts_not_matched', { result: 'not_run', reason });
          outcomes.set('matches_not_alerted', { result: 'not_run', reason });
        } else if (alertsOutcome?.result === 'failed') {
          const reason = 'Dependabot alerts are turned off';
          outcomes.set('alerts_not_matched', { result: 'not_run', reason });
          outcomes.set('matches_not_alerted', { result: 'not_run', reason });
        } else if (blocker !== undefined) {
          outcomes.set('alerts_not_matched', { result: 'not_run', reason: blocker });
          outcomes.set('matches_not_alerted', { result: 'not_run', reason: blocker });
        } else {
          const alerts: Alert[] = [];
          let url: string | undefined = `${base}/dependabot/alerts?state=open&per_page=100`;
          let failure: string | undefined;
          for (let page = 0; url !== undefined && page < ALERT_PAGES_MAX; page += 1) {
            const answer = await ask(url);
            const list =
              answer.status === 200 ? z.array(z.unknown()).safeParse(json(answer)) : undefined;
            if (list === undefined || !list.success) {
              failure = `GitHub answered ${answer.status}`;
              break;
            }
            for (const raw of list.data) {
              const alert = alertSchema.safeParse(raw);
              if (alert.success) alerts.push(alert.data);
            }
            url = nextLink(answer.link, apiUrl);
            if (url !== undefined && page + 1 === ALERT_PAGES_MAX)
              failure = 'too many alerts to page';
          }
          if (failure !== undefined) {
            outcomes.set('alerts_not_matched', { result: 'not_run', reason: failure });
            outcomes.set('matches_not_alerted', { result: 'not_run', reason: failure });
          } else {
            alertsOpen = alerts.length;
            const matches = (await readMatches(ctx.db, repo.id)).map((row) =>
              platformMatchSchema.parse(row)
            );
            const idsOf = (alert: Alert): Set<string> =>
              new Set(
                [
                  alert.security_advisory.ghsa_id,
                  alert.security_advisory.cve_id ?? '',
                  ...(alert.security_advisory.identifiers ?? []).map((id) => id.value),
                ]
                  .filter((id) => id !== '')
                  .map((id) => id.toUpperCase())
              );
            const matchIds = (match: z.infer<typeof platformMatchSchema>): Set<string> =>
              new Set(
                [
                  match.key,
                  ...match.identifiers.filter((id): id is string => typeof id === 'string'),
                ].map((id) => id.toUpperCase())
              );
            const samePackage = (ecosystem: string, a: string, b: string): boolean =>
              ecosystem === 'pypi'
                ? normalisedName('pypi', a) === normalisedName('pypi', b)
                : a.toLowerCase() === b.toLowerCase();
            const notMatched: string[] = [];
            let notInventoried = 0;
            let fixtureUnmatched = 0;
            let shippedUnmatched = 0;
            for (const alert of alerts) {
              const ecosystem = ALERT_ECOSYSTEMS[alert.dependency.package.ecosystem];
              if (ecosystem === undefined) {
                notInventoried += 1;
                continue;
              }
              const ids = idsOf(alert);
              const matched = matches.some(
                (match) =>
                  match.ecosystem === ecosystem &&
                  samePackage(ecosystem, match.package, alert.dependency.package.name) &&
                  [...matchIds(match)].some((id) => ids.has(id))
              );
              if (!matched) {
                if (isFixtureManifestPath(alert.dependency.manifest_path)) {
                  fixtureUnmatched += 1;
                } else {
                  shippedUnmatched += 1;
                }
                notMatched.push(
                  cut(
                    `#${alert.number} ${alert.security_advisory.ghsa_id} ${ecosystem}/${alert.dependency.package.name}`,
                    300
                  )
                );
              }
            }
            outcomes.set(
              'alerts_not_matched',
              notMatched.length === 0
                ? { result: 'passed' }
                : {
                    result: 'failed',
                    evidence: {
                      alerts_open: alerts.length,
                      not_matched: notMatched.length,
                      not_inventoried_ecosystems: notInventoried,
                      ...(fixtureUnmatched > 0
                        ? {
                            fixture_alerts: fixtureUnmatched,
                            fixture_manifest: shippedUnmatched === 0,
                          }
                        : {}),
                      sample: notMatched.slice(0, SAMPLE_MAX),
                    },
                  }
            );
            if (!repo.branches.includes(defaultBranch)) {
              outcomes.set('matches_not_alerted', {
                result: 'not_run',
                reason: 'the default branch is not watched',
              });
            } else {
              const notAlerted: string[] = [];
              for (const match of matches) {
                if (match.state === 'suppressed') continue;
                if (!Object.hasOwn(match.versions, defaultBranch)) continue;
                const ids = matchIds(match);
                const alerted = alerts.some(
                  (alert) =>
                    ALERT_ECOSYSTEMS[alert.dependency.package.ecosystem] === match.ecosystem &&
                    samePackage(match.ecosystem, match.package, alert.dependency.package.name) &&
                    [...idsOf(alert)].some((id) => ids.has(id))
                );
                if (!alerted)
                  notAlerted.push(cut(`${match.key} ${match.ecosystem}/${match.package}`, 300));
              }
              outcomes.set(
                'matches_not_alerted',
                notAlerted.length === 0
                  ? { result: 'passed' }
                  : {
                      result: 'failed',
                      evidence: {
                        branch: defaultBranch,
                        not_alerted: notAlerted.length,
                        sample: notAlerted.sort().slice(0, SAMPLE_MAX),
                      },
                    }
              );
            }
          }
        }

        // Dependabot pull requests open against main.
        const pulls: number[] = [];
        let pullFailure: string | undefined;
        for (let page = 1; page <= PULL_PAGES_MAX; page += 1) {
          const answer = await ask(`${base}/pulls?state=open&base=main&per_page=100&page=${page}`);
          const list =
            answer.status === 200 ? z.array(z.unknown()).safeParse(json(answer)) : undefined;
          if (list === undefined || !list.success) {
            pullFailure = `GitHub answered ${answer.status}`;
            break;
          }
          for (const raw of list.data) {
            const pull = pullSchema.safeParse(raw);
            if (
              pull.success &&
              pull.data.user?.login === 'dependabot[bot]' &&
              pull.data.base.ref === 'main'
            ) {
              pulls.push(pull.data.number);
            }
          }
          if (list.data.length < 100) break;
        }
        outcomes.set(
          'prs_against_main',
          pullFailure !== undefined
            ? { result: 'not_run', reason: pullFailure }
            : pulls.length === 0
              ? { result: 'passed' }
              : {
                  result: 'failed',
                  evidence: { open: pulls.length, pull_requests: pulls.slice(0, SAMPLE_MAX) },
                }
        );
      }
    }

    // File the failed checks and close the passed ones, in one transaction.
    const at = now();
    const assetKey = `repo:${repo.name}`;
    // The fingerprint the scanner's own finding of a rule carries: no anchor. A passed check
    // closes that finding and no other, so one a person filed by hand under the same rule with
    // an anchor of their own is never the scanner's to close.
    const ownFingerprint = (ruleId: string): string =>
      fingerprint({ source: 'posture', ruleId, assetKey });
    const counts = { findings_created: 0, findings_closed: 0, suppressed_by_workspace: 0 };
    const stored = await ctx.db.begin(async (tx) => {
      await tx`select pg_advisory_xact_lock(hashtextextended(${`panoptes:dependabot.check:${repo.id}`}::text, 0))`;
      const live = await tx`select id from repos where id = ${repo.id} for share`;
      if (live[0] === undefined) return false;
      // The same asset a CI report of this repository uses. One a person retired stays retired:
      // the job then fails and says so.
      await repositoryAsset(tx, repo.name, at);
      const activeSuppressions = await loadActiveSuppressions(tx, at);
      const suppressionHits = new Map<string, number>();

      const filePostureCheck = async (
        ruleId: string,
        check: string,
        title: string,
        baseSeverity: Severity,
        evidenceInput: Record<string, unknown>,
        description: string,
        remediation: string
      ): Promise<void> => {
        const decision = evaluateSuppression(
          {
            repoName: repo.name,
            source: 'posture',
            ruleId,
            path: null,
            severity: baseSeverity,
          },
          activeSuppressions,
          at
        );
        if (decision.kind !== 'none') {
          suppressionHits.set(decision.rule.id, (suppressionHits.get(decision.rule.id) ?? 0) + 1);
        }
        const key = ownFingerprint(ruleId);
        const prior = await readPriorSuppressionState(tx, key);
        if (decision.kind === 'suppress_at_scan') {
          counts.suppressed_by_workspace += 1;
          if (
            prior !== undefined &&
            (prior.status === 'open' || prior.status === 'awaiting_promotion')
          ) {
            const suppressionPatch = {
              suppressed_by: 'workspace_rule',
              suppression_rule_id: decision.rule.id,
              suppression_action: decision.rule.action,
              suppression_reason: cutText(decision.rule.reason, 500),
            };
            await tx`
              update findings
              set evidence = coalesce(evidence, '{}'::jsonb) || ${tx.json(suppressionPatch)}::jsonb
              where id = ${prior.id}`;
            const reason = cutText(
              `Workspace suppression (${decision.rule.name}): ${decision.rule.reason}`,
              1_900
            );
            await setStatus(tx, [prior.id], 'false_positive', reason, { kind: 'system' }, at);
          }
          return;
        }
        const effectiveSeverity =
          decision.kind === 'lower_severity' ? decision.severity : baseSeverity;
        const isHumanFalsePositive = prior?.isHumanFalsePositive === true;
        const wasWorkspaceRuleSuppressed = prior?.wasWorkspaceRuleSuppressed === true;
        const suppressionEvidence =
          decision.kind === 'lower_severity' || decision.kind === 'auto_false_positive'
            ? {
                suppression_rule_id: decision.rule.id,
                suppression_action: decision.rule.action,
                suppression_reason: cutText(decision.rule.reason, 500),
                ...(decision.kind === 'auto_false_positive' && !isHumanFalsePositive
                  ? { suppressed_by: 'workspace_rule' }
                  : {}),
              }
            : {};
        const filed = await fileFinding(tx, at, {
          source: 'posture',
          rule_id: ruleId,
          asset_key: assetKey,
          title,
          severity: effectiveSeverity,
          location: { repository: `${github.owner}/${github.name}` },
          evidence: { check, ...evidenceInput, ...suppressionEvidence },
          description,
          remediation,
        });
        if (filed.filed.created) counts.findings_created += 1;
        if (decision.kind === 'auto_false_positive') {
          if (
            !isHumanFalsePositive &&
            (filed.filed.status === 'open' ||
              filed.filed.status === 'awaiting_promotion' ||
              wasWorkspaceRuleSuppressed)
          ) {
            const needsUpdate =
              filed.filed.status !== 'false_positive' ||
              prior?.falsePositiveSeverity !== effectiveSeverity ||
              prior?.suppressedReason !== decision.reason;
            if (needsUpdate) {
              await setStatus(
                tx,
                [filed.filed.id],
                'false_positive',
                decision.reason,
                { kind: 'system' },
                at
              );
            }
          }
        } else if (wasWorkspaceRuleSuppressed) {
          await setStatus(
            tx,
            [filed.filed.id],
            'open',
            COMMENT_SUPPRESSION_GONE,
            { kind: 'system' },
            at
          );
        }
      };

      for (const check of DEPENDABOT_CHECKS) {
        const outcome = outcomes.get(check);
        const definition = CHECKS[check];
        if (outcome?.result === 'failed') {
          const baseSeverity: Severity =
            check === 'alerts_not_matched' && outcome.evidence.fixture_manifest === true
              ? 'low'
              : definition.severity;
          await filePostureCheck(
            `dependabot:${check}`,
            check,
            definition.title,
            baseSeverity,
            outcome.evidence,
            definition.description,
            definition.remediation
          );
        } else if (outcome?.result === 'passed') {
          const open = await tx<{ id: string }[]>`
            select id from findings
            where fingerprint = ${ownFingerprint(`dependabot:${check}`)}
              and status in ('open', 'awaiting_promotion')`;
          for (const { id } of open) {
            if (
              await closeFinding(
                tx,
                id,
                at,
                'Closed as fixed by the scanner: the Dependabot check passed.'
              )
            ) {
              counts.findings_closed += 1;
            }
          }
        }
      }
      // The settings checks the same way; one that did not run files and closes nothing.
      for (const check of GITHUB_SETTINGS_CHECKS) {
        const outcome = settings.get(check);
        const definition = GITHUB_SETTINGS[check];
        if (outcome?.result === 'failed') {
          await filePostureCheck(
            `github:${check}`,
            check,
            definition.title,
            definition.severity,
            outcome.evidence,
            definition.description,
            definition.remediation
          );
        } else if (outcome?.result === 'passed') {
          const open = await tx<{ id: string }[]>`
            select id from findings
            where fingerprint = ${ownFingerprint(`github:${check}`)}
              and status in ('open', 'awaiting_promotion')`;
          for (const { id } of open) {
            if (
              await closeFinding(
                tx,
                id,
                at,
                'Closed as fixed by the scanner: the GitHub settings check passed.'
              )
            ) {
              counts.findings_closed += 1;
            }
          }
        }
      }
      await recordSuppressionHits(tx, suppressionHits, at);
      return true;
    });
    if (!stored) return { skipped: 1 };

    const tally = { checks_passed: 0, checks_failed: 0, checks_not_run: 0 };
    const notRun: Record<string, number> = {};
    const reasons: Record<string, string> = {};
    for (const check of DEPENDABOT_CHECKS) {
      const outcome: Outcome = outcomes.get(check) ?? { result: 'not_run', reason: 'not reached' };
      if (outcome.result === 'passed') tally.checks_passed += 1;
      else if (outcome.result === 'failed') tally.checks_failed += 1;
      else {
        tally.checks_not_run += 1;
        notRun[`not_run_${check}`] = 1;
        reasons[check] = outcome.reason;
      }
    }
    // scans.list shows the counts (not_run_<check> among them); the reasons, the platform's own
    // fixed sentences, stay in the job's result.
    const settingsTally = { settings_passed: 0, settings_failed: 0, settings_not_run: 0 };
    const settingsReasons: Record<string, string> = {};
    for (const check of GITHUB_SETTINGS_CHECKS) {
      const outcome: SettingsOutcome = settings.get(check) ?? {
        result: 'not_run',
        reason: 'not reached',
      };
      if (outcome.result === 'passed') settingsTally.settings_passed += 1;
      else if (outcome.result === 'failed') settingsTally.settings_failed += 1;
      else {
        settingsTally.settings_not_run += 1;
        notRun[`not_run_github_${check}`] = 1;
        settingsReasons[check] = outcome.reason;
      }
    }
    return {
      ...tally,
      ...settingsTally,
      ...counts,
      ...notRun,
      alerts_open: alertsOpen,
      api_requests: requests,
      not_run_reasons: reasons,
      settings_not_run_reasons: settingsReasons,
    };
  };
}

// Repositories the optional scanner watches: repos.add, repos.list, repos.pause and repos.remove.
// The scanner reads each enabled repository's branches (scans.ts queues the work). Nothing here
// contacts a source host, and no credential is ever stored with a repository.

import { isIP } from 'node:net';
import {
  PanoptesError,
  FINDING_STATUSES,
  SEVERITIES,
  discoveredRepoFromRow,
  discoveryRunFromRow,
  isRepoName,
  repoFromRow,
  repoSchema,
  reportInput,
  untrustedTextSchema,
} from '@panoptes/core';
import { z } from 'zod';
import {
  type HandlerCtx,
  cursorSchema,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
} from './define.js';
import { REPOS_DISCOVER } from './scan-queue.js';
import {
  emptyBranchEngineHealth,
  loadBranchEngineHealth,
  repoBranchCoverageSchema,
  targetCoverageKey,
} from './scan-coverage.js';

export { REPOS_DISCOVER };

const REPO_COLUMNS = Object.keys(repoSchema.shape);

/** The branches a repository is watched on when repos.add names none. */
export const DEFAULT_BRANCHES: readonly string[] = Object.freeze(['main', 'staging']);

/**
 * A repository name: the name a report receipt carries (1 to 100 characters, path-like). Findings
 * are filed on the asset `repo:<name>`, the same asset a CI report for that repository uses, and
 * scan job dedupe keys hold the name.
 */
export const repoNameSchema = z
  .string()
  .refine(isRepoName, 'Use a repository name such as demo/shop.');

const BRANCH_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$/;

/**
 * Whether `branch` is a branch name the scanner will fetch: 1 to 100 ASCII letters, digits and
 * `. _ / -`, starting with a letter or digit (so never read as an option), with no `..`, no `//`,
 * no trailing `/` or `.` and no `.lock` ending, which git refuses in a ref name.
 */
export function isWatchableBranch(branch: string): boolean {
  return (
    BRANCH_PATTERN.test(branch) &&
    !branch.includes('..') &&
    !branch.includes('//') &&
    !branch.endsWith('/') &&
    !branch.endsWith('.') &&
    !branch.endsWith('.lock')
  );
}

// A watched branch must also be a branch a report receipt can name.
export const branchSchema = z
  .string()
  .refine(
    (branch) => isWatchableBranch(branch) && reportInput.shape.branch.safeParse(branch).success,
    'Use a branch name such as main.'
  );

const LOCAL_PATH = /^\/[A-Za-z0-9._/@+-]{1,1999}$/;
const HTTPS_URL = /^https:\/\/[A-Za-z0-9.-]+(:[0-9]{1,5})?(\/[A-Za-z0-9._~/-]*)?$/;

/**
 * Whether `url` is a repository location the scanner will fetch from: an https URL of a public
 * hostname on default port 443 with a path of ASCII letters, digits and `. _ ~ / -` (no user,
 * password, query, fragment, IP literal, local/internal host or non-443 port); or, when local
 * paths are permitted, an absolute local path with no `.` or `..` segment. Nothing else reaches
 * git, so no other transport (ssh, ext, a file URL with options) is ever used.
 */
export function isWatchableUrl(url: string, options: { allowLocal?: boolean } = {}): boolean {
  if (url.length === 0 || url.length > 2000) return false;
  if (url.startsWith('/')) {
    if (options.allowLocal === false) return false;
    return (
      LOCAL_PATH.test(url) && !url.split('/').some((segment) => segment === '.' || segment === '..')
    );
  }
  if (!HTTPS_URL.test(url)) return false;
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  if (
    parsed.protocol !== 'https:' ||
    (parsed.port !== '' && parsed.port !== '443') ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.search !== '' ||
    parsed.hash !== ''
  ) {
    return false;
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  const unbracketed = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (
    unbracketed === '' ||
    !unbracketed.includes('.') ||
    isIP(unbracketed) !== 0 ||
    unbracketed === 'localhost' ||
    unbracketed.endsWith('.localhost') ||
    unbracketed.endsWith('.local') ||
    unbracketed.endsWith('.internal') ||
    unbracketed.endsWith('.home.arpa')
  ) {
    return false;
  }
  return true;
}

const urlSchema = z
  .string()
  .refine(
    (value) => isWatchableUrl(value),
    'Use a public https URL (port 443, no IP literal, credentials, query or fragment), or an allowed absolute path.'
  );

async function requireActiveAdmin(ctx: HandlerCtx): Promise<string> {
  if (ctx.actor.kind !== 'account' || !ctx.actor.scopes.includes('admin')) {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
  const [account] = await ctx.db<{ id: string; role: string }[]>`
    select id, role from accounts where id = ${ctx.actor.id} and disabled_at is null for share`;
  if (!account || account.role !== 'admin') {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
  return account.id;
}

/**
 * A workspace folder of a repository, relative to its root (`tools`, `apps/hub`): ASCII letters,
 * digits and `. _ -` in segments split by `/`, no `.` or `..` segment, no leading or trailing `/`.
 */
export const workspaceFolderSchema = z
  .string()
  .regex(/^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/)
  .max(300)
  .refine(
    (folder) => !folder.split('/').some((segment) => segment === '.' || segment === '..'),
    'The folder must not hold a . or .. segment.'
  );

// A change to what the scanner reads is made by a signed-in administrator, never by a token.
const manual = { scope: 'admin', accountOnly: true, mcp: false, write: true } as const;

export const reposAdd = defineCapability({
  name: 'repos.add',
  title: 'Watch a repository',
  description:
    'Adds or updates a watched repository by name: its location (an https URL with no credentials, or an absolute path inside the scanner), its branches (main and staging unless given; a branch dropped loses its inventory), whether it is enabled, and not_shipped_roots, folders whose production dependencies do not ship (kept when left out). The name is the repository name of report receipts. Private repositories are read with the scanner token file, never a credential stored here. Nothing is read until the optional scanner runs with an engine switched on.',
  ...manual,
  input: z.strictObject({
    name: repoNameSchema,
    url: urlSchema,
    branches: z.array(branchSchema).min(1).max(20).optional(),
    enabled: z.boolean().default(true),
    not_shipped_roots: z.array(workspaceFolderSchema).max(50).optional(),
  }),
  output: repoSchema.extend({ created: z.boolean() }),
  async handler(ctx, input) {
    await requireActiveAdmin(ctx);
    const env = ctx.env ?? process.env;
    if (input.url.startsWith('/') && env.PANOPTES_ALLOW_LOCAL_REPOS !== '1') {
      throw new PanoptesError(
        'invalid_input',
        'Local repository paths are disabled unless PANOPTES_ALLOW_LOCAL_REPOS=1 is set.'
      );
    }
    const { db } = ctx;
    const now = ctx.now();
    const branches = [...new Set(input.branches ?? DEFAULT_BRANCHES)];
    const roots =
      input.not_shipped_roots === undefined ? null : [...new Set(input.not_shipped_roots)].sort();
    const kept = (
      column:
        'sync_state' | 'scan_state' | 'match_state' | 'history_state' | 'graph_state' | 'ai_state'
    ) => db`(
      select coalesce(jsonb_object_agg(key, value), '{}'::jsonb)
      from jsonb_each(r.${db(column)})
      where key = any(excluded.branches)
    )`;
    const rows = await db`
      insert into repos as r (name, url, branches, enabled, not_shipped_roots, created_at,
                              updated_at)
      values (${input.name}, ${input.url}, ${branches}::text[], ${input.enabled},
              coalesce(${roots}::text[], '{}'::text[]), ${now}, ${now})
      on conflict (name) do update set
        url = excluded.url,
        branches = excluded.branches,
        enabled = excluded.enabled,
        not_shipped_roots = coalesce(${roots}::text[], r.not_shipped_roots),
        updated_at = excluded.updated_at,
        sync_state = ${kept('sync_state')},
        scan_state = ${kept('scan_state')},
        match_state = ${kept('match_state')},
        history_state = ${kept('history_state')},
        graph_state = ${kept('graph_state')},
        ai_state = ${kept('ai_state')}
      returning ${db(REPO_COLUMNS.map((column) => 'r.' + column))}, (r.xmax = 0) as created`;
    const created = z.object({ created: z.boolean() }).parse(rows[0]).created;
    const repo = repoFromRow(rows[0]);
    // A branch no longer watched keeps no inventory, active graph rows or open chains.
    await db`
      delete from inventory_items
      where repo_id = ${repo.id} and branch <> all(${repo.branches}::text[])`;
    await db`
      update graph_nodes set gone_at = ${now}
      where repo = ${repo.name} and branch <> all(${repo.branches}::text[]) and gone_at is null`;
    await db`
      update graph_edges set gone_at = ${now}
      where repo = ${repo.name} and branch <> all(${repo.branches}::text[]) and gone_at is null`;
    await db`
      update chains set status = 'broken', closed_at = ${now}
      where repo = ${repo.name} and branch <> all(${repo.branches}::text[]) and status = 'open'`;
    return { ...repo, created };
  },
});

// Repositories are listed by name; the cursor holds the last name.
const reposCursorSchema = cursorSchema(z.tuple([repoNameSchema]));

export const reposList = defineCapability({
  name: 'repos.list',
  title: 'List watched repositories',
  description:
    'Lists the watched repositories by name, optionally only enabled or paused ones, each with its location, branches, whether it is enabled, per branch what the last successful inventory read recorded (the commit, when, and how many files and items), and per-branch scanner coverage status (complete, degraded, failed, or not_run) with failed engines, sanitized failure reasons, and last_good_engine_runs.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    enabled: z.boolean().optional(),
    limit: pageLimitSchema,
    cursor: reposCursorSchema.optional(),
  }),
  output: pageSchema(
    repoSchema.extend({
      branch_coverage: z.array(repoBranchCoverageSchema),
    })
  ),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select ${db(REPO_COLUMNS)} from repos
      where true
        ${input.enabled === undefined ? db`` : db`and enabled = ${input.enabled}`}
        ${input.cursor === undefined ? db`` : db`and name collate "C" > ${input.cursor[0]}`}
      order by name collate "C"
      limit ${input.limit + 1}`;
    const repos = rows.map((row) => repoFromRow(row));
    const pageRepos = repos.slice(0, input.limit);
    const engineHealthByBranch = await loadBranchEngineHealth(
      db,
      pageRepos.map((repo) => repo.name)
    );
    return pageFrom(
      repos,
      input.limit,
      (repo) => ({
        ...repo,
        branch_coverage: repo.branches.map((branch) => ({
          branch,
          ...(engineHealthByBranch.get(targetCoverageKey(repo.name, branch)) ??
            emptyBranchEngineHealth()),
        })),
      }),
      (repo) => [repo.name]
    );
  },
});

export const reposPause = defineCapability({
  name: 'repos.pause',
  title: 'Pause or resume a repository',
  description:
    'Pauses or resumes scanning of one watched repository. A paused repository keeps its inventory, findings and history; the schedule queues nothing for it and a requested scan is refused. A scan already running finishes.',
  ...manual,
  input: z.strictObject({ name: repoNameSchema, paused: z.boolean() }),
  output: repoSchema,
  async handler(ctx, input) {
    await requireActiveAdmin(ctx);
    const { db } = ctx;
    const rows = await db`
      update repos set enabled = ${!input.paused}, updated_at = ${ctx.now()}
      where name = ${input.name} returning ${db(REPO_COLUMNS)}`;
    if (rows[0] === undefined)
      throw new PanoptesError('not_found', 'No watched repository has this name.');
    return repoFromRow(rows[0]);
  },
});

export const reposRemove = defineCapability({
  name: 'repos.remove',
  title: 'Stop watching a repository',
  description:
    'Removes a watched repository with its stored inventory. Its findings, report receipts, scan history and repository record are kept as they are. Returns the name and how many inventory items were removed.',
  ...manual,
  input: z.strictObject({ name: repoNameSchema }),
  output: z.object({ name: repoNameSchema, inventory_items: z.int().min(0) }),
  async handler(ctx, input) {
    await requireActiveAdmin(ctx);
    const { db } = ctx;
    const found = await db<{ id: string }[]>`
      select id from repos where name = ${input.name} for update`;
    const repo = found[0];
    if (repo === undefined)
      throw new PanoptesError('not_found', 'No watched repository has this name.');
    const counts = await db<{ items: number }[]>`
      select count(*)::int as items from inventory_items where repo_id = ${repo.id}`;
    // The asset repo:<name> is shared with report intake and stays active.
    await db`delete from repos where id = ${repo.id}`;
    // The graph read from the repository is kept, gone, and its open chains close themselves.
    await db`
      update graph_nodes set gone_at = ${ctx.now()} where repo = ${input.name} and gone_at is null`;
    await db`
      update graph_edges set gone_at = ${ctx.now()} where repo = ${input.name} and gone_at is null`;
    await db`
      update chains set status = 'broken', closed_at = ${ctx.now()}
      where repo = ${input.name} and status = 'open'`;
    return { name: input.name, inventory_items: counts[0]?.items ?? 0 };
  },
});

const GITHUB_REPO_URL =
  /^https:\/\/github\.com\/([A-Za-z0-9-]{1,100})\/([A-Za-z0-9._-]{1,100}?)(?:\.git)?\/?$/;

/** The owner and name of a repository on github.com, or undefined for any other location. */
export function githubRepoOf(url: string): { owner: string; name: string } | undefined {
  const match = GITHUB_REPO_URL.exec(url);
  if (match?.[1] === undefined || match[2] === undefined) return undefined;
  if (match[2] === '.' || match[2] === '..') return undefined;
  return { owner: match[1], name: match[2] };
}

/** The discovery job; one at a time. */
export const REPOS_DISCOVER_JOB = Object.freeze({
  kind: REPOS_DISCOVER,
  payload: {},
  dedupe_key: REPOS_DISCOVER,
  lease_seconds: 900,
});

/** The posture rule a repository the organisation has and the platform does not watch files. */
export const REPO_NOT_WATCHED_RULE = 'discovery:repo-not-watched';

const DISCOVERED_MAX = 2_000;

const discoveredItemSchema = z.object({
  full_name: untrustedTextSchema,
  owner: untrustedTextSchema,
  name: untrustedTextSchema,
  visibility: z.string().nullable(),
  archived: z.boolean(),
  default_branch: untrustedTextSchema.nullable(),
  pushed_at: z.date().nullable(),
  url: untrustedTextSchema.nullable(),
  seen_at: z.date(),
  /** No longer listed by the owner's last complete listing. */
  gone: z.boolean(),
  /** The name of the enabled watch of this repository, or null when the platform does not watch it. */
  watched_as: z.string().nullable(),
  /** A name repos.add can take for it: a disabled watch's own name, else one no watch uses. */
  suggested_name: z.string().nullable(),
  /** The open posture finding of a repository not watched. */
  finding: z
    .object({ id: z.guid(), severity: z.enum(SEVERITIES), status: z.enum(FINDING_STATUSES) })
    .nullable(),
});

export const reposDiscovered = defineCapability({
  name: 'repos.discovered',
  title: 'List the repositories the token sees',
  description:
    'Lists every repository the daily discovery saw through the scanner GitHub token, beside the ' +
    'watch: whether it is watched and under which name, archived, no longer listed, its default ' +
    'branch and last push, the open finding of one not watched, and a name repos.add can take. ' +
    'Also how many each owner listing saw and when, or why it did not run: a private ' +
    'repository the token cannot see is not listed.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({}),
  output: z.object({
    owners: z.array(
      z.object({
        owner: untrustedTextSchema,
        checked_at: z.date(),
        outcome: z.string(),
        not_run_class: z.string().nullable(),
        seen: z.int().nullable(),
      })
    ),
    items: z.array(discoveredItemSchema).max(DISCOVERED_MAX),
  }),
  async handler(ctx) {
    const { db } = ctx;
    const runs = await db`
      select kind, scope, checked_at, outcome, not_run_class, seen from discovery_runs
      where kind = 'github_repos' order by scope collate "C"`;
    const watches = await db<{ name: string; url: string; enabled: boolean }[]>`
      select name, url, enabled from repos`;
    const byRepo = new Map<string, { name: string; enabled: boolean }>();
    for (const watch of watches) {
      const slug = githubRepoOf(watch.url);
      if (slug === undefined) continue;
      const key = `${slug.owner}/${slug.name}`.toLowerCase();
      const known = byRepo.get(key);
      if (known === undefined || (!known.enabled && watch.enabled)) byRepo.set(key, watch);
    }
    const taken = new Set(watches.map((watch) => watch.name));
    const rows = await db`
      select d.*, (
        select jsonb_build_object('id', f.id, 'severity', f.severity, 'status', f.status)
        from findings f join assets a on a.id = f.asset_id
        where a.key = 'github:' || d.full_name and f.rule_id = ${REPO_NOT_WATCHED_RULE}
          and f.status in ('open', 'awaiting_promotion')
        limit 1
      ) as finding
      from discovered_repos d
      order by d.gone_at is not null, d.archived, d.pushed_at desc nulls last,
               d.full_name collate "C"
      limit ${DISCOVERED_MAX}`;
    const items = rows.map((row) => {
      const repo = discoveredRepoFromRow(row);
      const fullName = z.object({ full_name: z.string() }).parse(row).full_name;
      const name = z.object({ name: z.string() }).parse(row).name;
      const owner = z.object({ owner: z.string() }).parse(row).owner;
      const watch = byRepo.get(fullName.toLowerCase());
      const watchedAs = watch?.enabled === true ? watch.name : null;
      let suggested: string | null = null;
      if (watchedAs === null) {
        if (watch !== undefined) suggested = watch.name;
        else {
          const own = repoNameSchema.safeParse(name);
          const prefixed = repoNameSchema.safeParse(`${owner}-${name}`);
          if (own.success && !taken.has(own.data)) suggested = own.data;
          else if (prefixed.success && !taken.has(prefixed.data)) suggested = prefixed.data;
        }
      }
      return {
        ...repo,
        gone: repo.gone_at !== null,
        watched_as: watchedAs,
        suggested_name: suggested,
        finding: discoveredItemSchema.shape.finding.parse(row.finding ?? null),
      };
    });
    // Not watched first: a watched repository sorts after the rest, keeping the order within.
    items.sort((a, b) => Number(a.watched_as !== null) - Number(b.watched_as !== null));
    return {
      owners: runs.map((row) => {
        const run = discoveryRunFromRow(row);
        return {
          owner: run.scope,
          checked_at: run.checked_at,
          outcome: run.outcome,
          not_run_class: run.not_run_class,
          seen: run.seen,
        };
      }),
      items,
    };
  },
});

export const reposCapabilities = [
  reposAdd,
  reposList,
  reposPause,
  reposRemove,
  reposDiscovered,
] as const;

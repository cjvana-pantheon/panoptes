// pulls.list and pulls.get: the pull requests the scanner's pulls.scan saw on watched github.com
// repositories, each with what its scan counted and the open findings filed on its own asset
// (`pull:<repo>#<number>`, parented to `repo:<repo>`), and the reviewer's comments when they were
// read. Every title, author, ref, link and comment was written on GitHub and leaves as outside
// text. Findings are triaged with findings.triage, as any finding is.

import {
  PanoptesError,
  FINDING_SOURCES,
  FINDING_STATUSES,
  PULL_REQUEST_STATES,
  REVIEW_READ_STATES,
  SEVERITIES,
  untrusted,
  untrustedJson,
  untrustedTextSchema,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import {
  CURSOR_TIME_FORMAT,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
} from './define.js';
import { repositoryAsset } from './intake.js';
import { repoNameSchema } from './repos.js';

/** The asset key a pull request's findings are filed on. */
export function pullAssetKey(repo: string, number: number): string {
  return `pull:${repo}#${String(number)}`;
}

/**
 * Ensures the pull request asset `pull:<repo>#<number>` exists as an active child of
 * `repo:<repo>`, backfilling parent_id if an older row lacked one. Refuses retired or conflicting
 * assets rather than un-retiring them.
 */
export async function pullRequestAsset(
  tx: TransactionSql,
  repo: string,
  number: number,
  at: Date
): Promise<{ id: string; key: string }> {
  const parent = await repositoryAsset(tx, repo, at);
  const key = pullAssetKey(repo, number);
  const name = `${repo}#${String(number)}`;
  const [asset] = await tx<{ id: string; key: string }[]>`
    insert into assets (parent_id, kind, key, name, first_seen_at, last_seen_at)
    values (${parent.id}, 'pull_request', ${key}, ${name}, ${at}, ${at})
    on conflict (key) do update set
      parent_id = coalesce(assets.parent_id, excluded.parent_id),
      last_seen_at = greatest(assets.last_seen_at, excluded.last_seen_at)
    where assets.retired_at is null and assets.kind = 'pull_request'
      and (assets.parent_id is null or assets.parent_id = excluded.parent_id)
    returning id, key`;
  if (!asset)
    throw new PanoptesError('conflict', 'The pull request asset is retired or belongs elsewhere.');
  return asset;
}

const COUNT_NAME = /^[a-z_]{1,40}$/;

/** The whole-number counts of a pull request's last scan; anything else is dropped. */
function countsOf(scan: unknown): Record<string, number> {
  if (typeof scan !== 'object' || scan === null || Array.isArray(scan)) return {};
  const counts: Record<string, number> = {};
  for (const [key, value] of Object.entries(scan)) {
    if (COUNT_NAME.test(key) && Number.isInteger(value) && Number(value) >= 0) {
      counts[key] = Number(value);
    }
  }
  return counts;
}

const pullItemSchema = z.object({
  id: z.guid(),
  repo: repoNameSchema,
  number: z.int().positive(),
  title: untrustedTextSchema,
  author: untrustedTextSchema.nullable(),
  url: untrustedTextSchema.nullable(),
  base_ref: untrustedTextSchema,
  head_ref: untrustedTextSchema,
  head_sha: z.string(),
  from_fork: z.boolean(),
  draft: z.boolean(),
  state: z.enum(PULL_REQUEST_STATES),
  opened_at: z.date().nullable(),
  updated_at: z.date().nullable(),
  closed_at: z.date().nullable(),
  /** The head last scanned, and when; null until a scan read the pull request's files. */
  scanned_sha: z.string().nullable(),
  scanned_at: z.date().nullable(),
  /** The last scan's counts (files read and skipped, findings, already on the repository). */
  scan: z.record(z.string(), z.int().min(0)),
  findings_open: z.int().min(0),
  findings_by_severity: z.record(z.string(), z.int().min(0)),
  review_state: z.enum(REVIEW_READ_STATES),
});

const rowSchema = z.object({
  id: z.guid(),
  repo: z.string(),
  number: z.int(),
  title: z.string(),
  author: z.string().nullable(),
  url: z.string().nullable(),
  base_ref: z.string(),
  head_ref: z.string(),
  head_sha: z.string(),
  from_fork: z.boolean(),
  draft: z.boolean(),
  state: z.enum(PULL_REQUEST_STATES),
  opened_at: z.date().nullable(),
  updated_at: z.date().nullable(),
  closed_at: z.date().nullable(),
  scanned_sha: z.string().nullable(),
  scanned_at: z.date().nullable(),
  scan: z.unknown(),
  review_state: z.enum(REVIEW_READ_STATES),
  review_read_at: z.date().nullable(),
  review_comments: z.unknown(),
  severities: z.record(z.string(), z.int()).nullable(),
  sort_at_cursor: z.string(),
});

function itemOf(row: z.infer<typeof rowSchema>): z.infer<typeof pullItemSchema> {
  const severities = row.severities ?? {};
  return {
    id: row.id,
    repo: row.repo,
    number: row.number,
    title: untrusted(row.title),
    author: row.author === null ? null : untrusted(row.author),
    url: row.url === null ? null : untrusted(row.url),
    base_ref: untrusted(row.base_ref),
    head_ref: untrusted(row.head_ref),
    head_sha: row.head_sha,
    from_fork: row.from_fork,
    draft: row.draft,
    state: row.state,
    opened_at: row.opened_at,
    updated_at: row.updated_at,
    closed_at: row.closed_at,
    scanned_sha: row.scanned_sha,
    scanned_at: row.scanned_at,
    scan: countsOf(row.scan),
    findings_open: Object.values(severities).reduce((a, b) => a + b, 0),
    findings_by_severity: severities,
    review_state: row.review_state,
  };
}

const listCursorSchema = cursorSchema(z.tuple([cursorTimePart, cursorUuidPart]));

export const pullsList = defineCapability({
  name: 'pulls.list',
  title: 'List pull requests',
  description:
    'Lists the pull requests the scan saw on watched github.com repositories, open by default, ' +
    'newest change first, optionally of one repository: each with its title, author, refs, ' +
    'whether it comes from a fork, the head last scanned and what that scan counted, and its ' +
    'open findings by severity. Titles, authors, refs and links are outside text.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    repo: repoNameSchema.optional(),
    state: z.enum(PULL_REQUEST_STATES).default('open'),
    limit: pageLimitSchema,
    cursor: listCursorSchema.optional(),
  }),
  output: pageSchema(pullItemSchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select p.id, r.name as repo, p.number, p.title, p.author, p.url, p.base_ref, p.head_ref,
             p.head_sha, p.from_fork, p.draft, p.state, p.opened_at, p.updated_at, p.closed_at,
             p.scanned_sha, p.scanned_at, p.scan, p.review_state, p.review_read_at,
             p.review_comments,
             (select jsonb_object_agg(severity, n) from (
                select f.severity, count(*)::int as n
                from findings f join assets a on a.id = f.asset_id
                where a.key = 'pull:' || r.name || '#' || p.number::text
                  and f.status in ('open', 'awaiting_promotion', 'triaged')
                group by f.severity) s) as severities,
             to_char(coalesce(p.updated_at, p.seen_at) at time zone 'UTC', ${CURSOR_TIME_FORMAT})
               as sort_at_cursor
      from pull_requests p join repos r on r.id = p.repo_id
      where p.state = ${input.state}
        ${input.repo === undefined ? db`` : db`and r.name = ${input.repo}`}
        ${
          input.cursor === undefined
            ? db``
            : db`and (coalesce(p.updated_at, p.seen_at), p.id) < (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
        }
      order by coalesce(p.updated_at, p.seen_at) desc, p.id desc
      limit ${input.limit + 1}`;
    const parsed = rows.map((row) => rowSchema.parse(row));
    return pageFrom(parsed, input.limit, itemOf, (row) => [row.sort_at_cursor, row.id]);
  },
});

const findingItemSchema = z.object({
  id: z.guid(),
  source: z.enum(FINDING_SOURCES),
  rule_id: z.string(),
  severity: z.enum(SEVERITIES),
  status: z.enum(FINDING_STATUSES),
  title: untrustedTextSchema,
  location: untrustedTextSchema.nullable(),
  first_seen_at: z.date(),
  last_seen_at: z.date(),
});

const PULL_FINDINGS_MAX = 500;

export const pullsGet = defineCapability({
  name: 'pulls.get',
  title: 'Get a pull request',
  description:
    'Gets one pull request the scan saw by repository and number: what pulls.list gives, up to ' +
    '500 findings filed on it (what it introduces, any status) with a truncation indicator, and ' +
    'the comments the reviewer named by the scanner setting left on it, with whether they could ' +
    'be read. Comments, titles and locations are outside text. Triage a finding with findings.triage.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({ repo: repoNameSchema, number: z.int().positive().max(2_147_483_647) }),
  output: z.object({
    pull: pullItemSchema,
    findings: z.array(findingItemSchema),
    findings_truncated: z.boolean(),
    review: z.object({
      state: z.enum(REVIEW_READ_STATES),
      read_at: z.date().nullable(),
      comments: untrustedTextSchema,
    }),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select p.id, r.name as repo, p.number, p.title, p.author, p.url, p.base_ref, p.head_ref,
             p.head_sha, p.from_fork, p.draft, p.state, p.opened_at, p.updated_at, p.closed_at,
             p.scanned_sha, p.scanned_at, p.scan, p.review_state, p.review_read_at,
             p.review_comments,
             (select jsonb_object_agg(severity, n) from (
                select f.severity, count(*)::int as n
                from findings f join assets a on a.id = f.asset_id
                where a.key = 'pull:' || r.name || '#' || p.number::text
                  and f.status in ('open', 'awaiting_promotion', 'triaged')
                group by f.severity) s) as severities,
             to_char(coalesce(p.updated_at, p.seen_at) at time zone 'UTC', ${CURSOR_TIME_FORMAT})
               as sort_at_cursor
      from pull_requests p join repos r on r.id = p.repo_id
      where r.name = ${input.repo} and p.number = ${input.number}`;
    const row = rows[0] === undefined ? undefined : rowSchema.parse(rows[0]);
    if (row === undefined)
      throw new PanoptesError('not_found', 'the scan has seen no such pull request');
    const findings = await db`
      select f.id, f.source, f.rule_id, f.severity, f.status, f.title, f.location,
             f.first_seen_at, f.last_seen_at
      from findings f join assets a on a.id = f.asset_id
      where a.key = ${pullAssetKey(input.repo, input.number)}
      order by array_position(${[...SEVERITIES].reverse()}::text[], f.severity), f.first_seen_at, f.id
      limit ${PULL_FINDINGS_MAX + 1}`;
    const findingsTruncated = findings.length > PULL_FINDINGS_MAX;
    return {
      pull: itemOf(row),
      findings: findings.slice(0, PULL_FINDINGS_MAX).map((finding) => {
        const parsed = z
          .object({
            id: z.guid(),
            source: z.enum(FINDING_SOURCES),
            rule_id: z.string(),
            severity: z.enum(SEVERITIES),
            status: z.enum(FINDING_STATUSES),
            title: z.string(),
            location: z.unknown(),
            first_seen_at: z.date(),
            last_seen_at: z.date(),
          })
          .parse(finding);
        return {
          ...parsed,
          title: untrusted(parsed.title),
          location: parsed.location === null ? null : untrustedJson(parsed.location),
        };
      }),
      findings_truncated: findingsTruncated,
      review: {
        state: row.review_state,
        read_at: row.review_read_at,
        comments: untrustedJson(Array.isArray(row.review_comments) ? row.review_comments : []),
      },
    };
  },
});

export const pullsCapabilities = [pullsList, pullsGet] as const;

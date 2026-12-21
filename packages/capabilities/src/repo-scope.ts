// Exact repository asset scope matching across a repository asset (`repo:<repo>`),
// linked child/pull-request assets (`parent_id -> repo:<repo>`), and detached pull-request
// assets (`pull:<repo>#<number>` even when `parent_id` is null or the watch row was removed).
//
// Anti-collision invariant: `org/app` MUST NEVER match `org/app-web`, `org/app2`, `org/app/sub`,
// `other/org/app`, or `pull:org/app-web#1`. All matching uses exact key equality or literal
// `starts_with` on `'pull:' || repo || '#'` followed by an all-digit PR number suffix.

import { createHash } from 'node:crypto';
import type { TransactionSql } from '@panoptes/db';

export const ACTIVE_FINDING_STATUSES = ['open', 'triaged', 'awaiting_promotion'] as const;
export type ActiveFindingStatus = (typeof ACTIVE_FINDING_STATUSES)[number];

const ACTIVE_STATUS_SET: ReadonlySet<string> = new Set(ACTIVE_FINDING_STATUSES);

export function isActiveFindingStatus(status: string): status is ActiveFindingStatus {
  return ACTIVE_STATUS_SET.has(status);
}

/** Exact asset key for a repository (`repo:<repo>`). */
export function repoAssetKey(repo: string): string {
  return `repo:${repo}`;
}

/** Exact literal prefix for pull-request assets belonging to `repo` (`pull:<repo>#`). */
export function pullAssetPrefix(repo: string): string {
  return `pull:${repo}#`;
}

/**
 * Parses the numeric pull request number from `pull:<repo>#<number>` for an exact `repo`,
 * returning `null` for any non-matching repo, prefix collision (`org/app-web`), or non-numeric tail.
 */
export function parsePullAssetNumber(assetKey: string, repo: string): number | null {
  const prefix = pullAssetPrefix(repo);
  if (!assetKey.startsWith(prefix)) return null;
  const tail = assetKey.slice(prefix.length);
  if (!/^[0-9]+$/.test(tail)) return null;
  const parsed = Number(tail);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

/** Whether `assetKey` is an exact `pull:<repo>#<digits>` key for `repo`. */
export function matchesDetachedPullAssetKey(assetKey: string, repo: string): boolean {
  return parsePullAssetNumber(assetKey, repo) !== null;
}

/**
 * Classifies an asset relative to an exact repository name `repo`:
 * - `'repo'`: exact `repo:<repo>` asset or non-PR child asset parented to `repo:<repo>`
 * - `'linked_pull'`: `pull_request` asset whose repo parent is `repo:<repo>`
 * - `'detached_pull'`: `pull_request` asset with no repo parent whose key is `pull:<repo>#<digits>`
 * - `null`: outside `repo`'s exact scope
 */
export function classifyRepoAsset(
  repo: string,
  asset: { key: string; kind: string; parent_key: string | null }
): 'repo' | 'linked_pull' | 'detached_pull' | null {
  const targetRepoKey = repoAssetKey(repo);
  if (asset.key === targetRepoKey) return 'repo';
  if (asset.parent_key === targetRepoKey) {
    return asset.kind === 'pull_request' ? 'linked_pull' : 'repo';
  }
  if (
    asset.kind === 'pull_request' &&
    asset.parent_key === null &&
    matchesDetachedPullAssetKey(asset.key, repo)
  ) {
    return 'detached_pull';
  }
  return null;
}

/** Whether `asset` falls inside `repo`'s exact scope (optionally including linked & detached PRs). */
export function matchesRepoAsset(
  repo: string,
  asset: { key: string; kind: string; parent_key: string | null },
  includePulls = true
): boolean {
  const kind = classifyRepoAsset(repo, asset);
  if (kind === null) return false;
  return includePulls ? true : kind === 'repo';
}

/**
 * SQL predicate matching findings whose asset belongs to exact repository `repo`, requiring:
 * - asset table joined as `a` (or `asset`)
 * - repo parent joined as `left join assets parent on parent.id = a.parent_id and parent.kind = 'repo'`
 *   (or `repo_parent` when `aliases.parent = 'repo_parent'`).
 *
 * Works even after `repos.remove` deletes the watch row or when PR assets are detached (`parent_id is null`).
 */
export function repoScopeSql(
  db: TransactionSql,
  repo: string,
  includePulls = true,
  aliases: { asset?: 'a' | 'asset'; parent?: 'parent' | 'repo_parent' } = {}
) {
  const assetAlias = aliases.asset ?? 'a';
  const parentAlias = aliases.parent ?? 'parent';
  const repoKey = repoAssetKey(repo);
  const pullPrefix = pullAssetPrefix(repo);
  const aKey = assetAlias === 'a' ? db`a.key` : db`asset.key`;
  const aKind = assetAlias === 'a' ? db`a.kind` : db`asset.kind`;
  const pId = parentAlias === 'parent' ? db`parent.id` : db`repo_parent.id`;
  const pKey = parentAlias === 'parent' ? db`parent.key` : db`repo_parent.key`;
  if (!includePulls) {
    return db`(${aKey} = ${repoKey} or (${pKey} = ${repoKey} and ${aKind} <> 'pull_request'))`;
  }
  return db`(
    ${aKey} = ${repoKey}
    or ${pKey} = ${repoKey}
    or (
      ${aKind} = 'pull_request'
      and ${pId} is null
      and starts_with(${aKey}, ${pullPrefix})
      and substr(${aKey}, length(${pullPrefix}) + 1) ~ '^[0-9]+$'
    )
  )`;
}

/**
 * Deterministic SHA-256 hex digest over `(repo, include_pulls)` and the sorted full set of
 * matching active finding IDs. Any active finding added, closed, or reopened changes the digest.
 */
export function computeRetirementScopeDigest(
  repo: string,
  includePulls: boolean,
  activeFindingIds: readonly string[]
): string {
  const sortedIds = [...activeFindingIds].sort();
  return createHash('sha256')
    .update(
      JSON.stringify({
        v: 1,
        repo,
        include_pulls: includePulls,
        active_finding_ids: sortedIds,
      })
    )
    .digest('hex');
}

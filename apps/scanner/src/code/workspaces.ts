// Longest-prefix workspace matching against service_workspaces, so file-based scanner findings
// can record which configured workspace a path belongs to without changing asset keys or
// fingerprints.

import type { Sql, TransactionSql } from '@panoptes/db';

function normalizeRelative(value: string): string {
  return value
    .replace(/^\.\/+/, '')
    .replace(/^\/+/, '')
    .replace(/\/+$/, '');
}

/**
 * Returns the most specific workspace in `workspaces` that contains `filePath`, or null if none
 * matches. Root workspace `.` matches any path when no deeper workspace matches. A prefix only
 * matches on a segment boundary (`apps/hub` matches `apps/hub/src/a.ts`, never `apps/hub-v2/a.ts`).
 */
export function matchWorkspace(filePath: string, workspaces: readonly string[]): string | null {
  const normalizedFile = normalizeRelative(filePath);
  if (normalizedFile === '') return null;
  let best: string | null = null;
  let bestLen = -1;
  for (const raw of workspaces) {
    if (raw === '.') {
      if (bestLen < 0) {
        best = '.';
        bestLen = 0;
      }
      continue;
    }
    const ws = normalizeRelative(raw);
    if (ws === '') continue;
    if (normalizedFile === ws || normalizedFile.startsWith(`${ws}/`)) {
      if (ws.length > bestLen) {
        best = raw;
        bestLen = ws.length;
      }
    }
  }
  return best;
}

/** Active workspaces attached to services for `repository`. */
export async function loadRepoWorkspaces(
  db: Sql | TransactionSql,
  repository: string
): Promise<string[]> {
  const rows = await db<{ workspace: string }[]>`
    select workspace from service_workspaces
    where repository = ${repository} and removed_at is null
    order by workspace collate "C"`;
  return rows.map((row) => row.workspace);
}

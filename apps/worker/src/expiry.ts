import type { Sql } from '@panoptes/db';

// Expiration is enforced during sign-in and on every request. This is only
// housekeeping, with a short grace period for operational troubleshooting.
const grace = 24 * 60 * 60 * 1000;

export async function expiryCycle(db: Sql, now: Date, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return;
  const cutoff = new Date(now.getTime() - grace);
  await db.begin(async (tx) => {
    for (const table of ['sessions', 'signin_links']) {
      if (signal?.aborted) break;
      await tx`with aged as (
        select id from ${tx(table)} where expires_at <= ${cutoff}
        order by expires_at, id limit 1000 for update skip locked
      ) delete from ${tx(table)} records using aged where records.id = aged.id`;
    }
    // webauthn_challenges revokes UPDATE from panoptes_app, so prune without FOR UPDATE.
    if (!signal?.aborted) {
      await tx`with aged as (
        select id from webauthn_challenges where expires_at <= ${cutoff}
        order by expires_at, id limit 1000
      ) delete from webauthn_challenges records using aged where records.id = aged.id`;
    }
  });
}

import { PanoptesError } from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';

// Omission preserves explicit assignments by existing clients. Null means
// the operator saw no owner. A suspended owner is still a recorded assignment.
export const expectedOwner = z
  .strictObject({ id: z.guid().toLowerCase(), inactive: z.boolean() })
  .nullable();

const changed = () => new PanoptesError('conflict', 'The owner changed. Refresh the ticket.');

export async function checkOwner(
  db: TransactionSql,
  actual: string | null,
  expected: z.output<typeof expectedOwner>,
  next: string | null
) {
  if (actual !== (expected?.id ?? null)) throw changed();
  if (expected) await checkOwnerStatus(db, expected, next);
}

export async function checkOwnerStatus(
  db: TransactionSql,
  expected: NonNullable<z.output<typeof expectedOwner>>,
  next: string | null
) {
  // Match people.update's lock order when a transfer and an access change
  // involve the same two accounts. Keep both statuses stable until commit.
  const accounts = await db`select id,disabled_at is not null as inactive from accounts
    where id in (${expected.id},${next}) order by id for share`;
  const owner = accounts.find((row) => row.id === expected.id);
  if (owner?.inactive !== expected.inactive) throw changed();
}

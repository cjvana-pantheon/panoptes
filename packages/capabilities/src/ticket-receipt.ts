import { untrusted, untrustedTextSchema } from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';

// One finding can occur in many receipts. Select the latest real receipt instead
// of trusting an arbitrary path in caller-supplied evidence. A case has no receipt.
export const ticketReceipt = (db: TransactionSql) => db`left join lateral (
 select r.repository, r.workspace
 from intake_entries e join intake_reports r on r.id=e.report_id
 where t.kind='finding' and e.finding_id=t.id
 order by r.created_at desc, r.id desc limit 1
) as receipt on true`;

export const ticketContext = {
  repository: untrustedTextSchema.nullable(),
  workspace: untrustedTextSchema.nullable(),
};

export function receiptContext(row: Record<string, unknown>) {
  return {
    repository: row.repository === null ? null : untrusted(z.string().parse(row.repository)),
    workspace: row.workspace === null ? null : untrusted(z.string().parse(row.workspace)),
  };
}

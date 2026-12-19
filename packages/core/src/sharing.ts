import { z } from 'zod';
import { untrusted, untrustedTextSchema } from './untrusted.js';

export const TICKET_PROVIDERS = ['github', 'jira', 'linear'] as const;
export const TICKET_STATES = ['open', 'in_progress', 'blocked', 'done'] as const;

export type TicketProvider = (typeof TICKET_PROVIDERS)[number];
export type TicketState = (typeof TICKET_STATES)[number];

export function ticketKey(provider: TicketProvider, value: string): string | null {
  const text = value.trim();
  if (text.length > 153 || !/^[!-~]+$/.test(text)) return null;
  if (provider !== 'github') {
    const ref = text.toUpperCase();
    return /^[A-Z][A-Z0-9_]{0,31}-[1-9][0-9]{0,11}$/.test(ref) ? ref : null;
  }
  const ref = text.toLowerCase();
  const match =
    /^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?\/([a-z0-9_.-]{1,100})#[1-9][0-9]{0,11}$/.exec(ref);
  return match && match[1] !== '.' && match[1] !== '..' ? ref : null;
}

const eventRow = z.object({
  id: z.guid(),
  finding_id: z.guid(),
  actor_account_id: z.guid(),
  link_id: z.guid(),
  sequence_no: z.int().positive(),
  provider: z.enum(TICKET_PROVIDERS),
  reference: z.string(),
  state: z.enum(TICKET_STATES),
  action: z.enum(['linked', 'updated', 'removed']),
  at: z.date(),
});
export const sharingRecords = {
  sharing_events: {
    row: eventRow,
    schema: eventRow.extend({ reference: untrustedTextSchema }),
    untrusted: ['reference'],
    fromRow(raw: unknown) {
      const item = eventRow.parse(raw);
      return { ...item, reference: untrusted(item.reference) };
    },
  },
} as const;

import { z } from 'zod';
import { untrusted, untrustedTextSchema } from './untrusted.js';

export const DATA_CLASSES = [
  'unclassified',
  'credential',
  'credential_derived',
  'payment',
  'contact',
  'network',
  'business_figures',
  'user_content',
  'file_reference',
  'membership',
  'sharing',
] as const;
export const REVIEW_KINDS = ['grant', 'data'] as const;
export const REVIEW_DECISIONS = ['keep', 'remove_requested', 'automatic', ...DATA_CLASSES] as const;
export const governanceScopeSchema = z.object({
  singleton: z.literal(true),
  identity_ids: z.array(z.guid()).max(250),
  review_days: z.int().min(1).max(365),
  version: z.int().positive(),
  changed_by: z.guid(),
  changed_at: z.date(),
});

const digest = z.string().regex(/^[a-f0-9]{64}$/);
const storedDecision = z.object({
  id: z.string().regex(/^[0-9]+$/),
  kind: z.enum(REVIEW_KINDS),
  subject: digest,
  revision: digest,
  decision: z.enum(REVIEW_DECISIONS),
  reason: z.string(),
  reviewer_id: z.guid(),
  reviewed_at: z.date(),
  expires_at: z.date().nullable(),
});
export const governanceReviewSchema = storedDecision.extend({ reason: untrustedTextSchema });
export type GovernanceReview = z.output<typeof governanceReviewSchema>;
export function governanceReviewFromRow(input: unknown): GovernanceReview {
  const review = storedDecision.parse(input);
  return { ...review, reason: untrusted(review.reason) };
}

export const governanceRecords = {
  governance_scope: {
    row: governanceScopeSchema,
    schema: governanceScopeSchema,
    fromRow: (input: unknown) => governanceScopeSchema.parse(input),
    untrusted: [],
  },
  governance_reviews: {
    row: storedDecision,
    schema: governanceReviewSchema,
    fromRow: governanceReviewFromRow,
    untrusted: ['reason'],
  },
} as const;

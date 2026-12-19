import { z } from 'zod';

const windowSchema = z.object({ usedPercent: z.number().nonnegative() }).nullable();
const bucket = z.object({
  limitId: z.string().nullish(),
  primary: windowSchema,
  secondary: windowSchema.optional(),
  spendControlReached: z.boolean().nullish(),
  rateLimitReachedType: z.string().nullish(),
  ordinaryUsageAllowed: z.boolean().nullish(),
});

// App-server can return both the compatibility view and the metered Codex
// view. Neither one may override a stricter window or a provider hold.
// Keep this local to the two clients. The desk never needs raw plan data.
export const codexAllowance = z
  .object({
    ordinaryUsageAllowed: z.boolean().nullish(),
    rateLimits: bucket.optional(),
    rateLimitsByLimitId: z
      .object({
        codex: bucket.extend({ limitId: z.literal('codex').nullish() }).optional(),
      })
      .nullish(),
  })
  .transform(({ ordinaryUsageAllowed, rateLimits, rateLimitsByLimitId }): number | null => {
    const buckets = [rateLimits, rateLimitsByLimitId?.codex].filter(
      (b): b is z.infer<typeof bucket> =>
        b !== undefined && (b.limitId == null || b.limitId === 'codex')
    );
    if (
      ordinaryUsageAllowed === false ||
      buckets.some(
        (b) => b.spendControlReached || b.rateLimitReachedType || b.ordinaryUsageAllowed === false
      )
    )
      return 0;
    // Older clients omit the access flag. Explicit null means the answer is
    // unknown. A bucket with no readable window cannot authorize a draft.
    if (
      !buckets.length ||
      ordinaryUsageAllowed === null ||
      buckets.some((b) => b.ordinaryUsageAllowed === null || (!b.primary && !b.secondary))
    )
      return null;
    const used = buckets
      .flatMap((b) => [b.primary, b.secondary])
      .flatMap((w) => (w ? [w.usedPercent] : []));
    return Math.max(0, 100 - Math.max(...used));
  });

import { z } from 'zod';
import { EVENT_ACTIONS, EVENT_ACTOR_KINDS, EVENT_OUTCOMES } from './enums.js';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

export const viewKindSchema = z.enum(['search', 'hunt']);
export const viewNameSchema = z
  .string()
  .trim()
  .min(1)
  .max(80)
  .refine((value) => value.isWellFormed() && !/\p{Cc}/u.test(value));

const instant = z.iso
  .datetime()
  .refine((value) => Date.parse(value) % 60000 === 0 && new Date(value).getUTCFullYear() > 0);
export const savedWindowSchema = z.discriminatedUnion('type', [
  z
    .strictObject({ type: z.literal('fixed'), since: instant, until: instant })
    .refine((w) => Date.parse(w.until) > Date.parse(w.since)),
  z.strictObject({
    type: z.literal('relative'),
    minutes: z
      .int()
      .min(1)
      .max(92 * 1440),
  }),
]);
const fields = {
  window: savedWindowSchema,
  action: z.union([z.enum(EVENT_ACTIONS), z.literal('')]),
  actorKind: z.union([z.enum(EVENT_ACTOR_KINDS), z.literal('')]),
  source: z.union([z.literal(''), z.string().regex(/^[a-z0-9][a-z0-9._-]{0,99}$/)]),
};
const search = z.strictObject({
  ...fields,
  kind: z.literal('search'),
  actorId: z
    .string()
    .max(300)
    .refine((value) => value.isWellFormed() && !value.includes(String.fromCharCode(0))),
  address: z.union([z.literal(''), z.ipv4(), z.ipv6(), z.cidrv4(), z.cidrv6()]),
});
const hunt = z
  .strictObject({
    ...fields,
    kind: z.literal('hunt'),
    outcome: z.union([z.enum(EVENT_OUTCOMES), z.literal('')]),
    bucket: z.enum(['', 'minute', 'hour', 'day']),
    limit: z.int().min(1).max(500),
    groups: z
      .array(
        z.enum([
          'action',
          'actor_kind',
          'actor_id',
          'source',
          'outcome',
          'country',
          'asn',
          'network',
          'org_id',
          'project_id',
          'target_kind',
        ])
      )
      .max(4)
      .refine((items) => new Set(items).size === items.length),
  })
  .refine(
    (d) =>
      d.window.type === 'relative' ||
      Date.parse(d.window.until) - Date.parse(d.window.since) <= 92 * 86400000
  );

export const savedDefinitionSchema = z.discriminatedUnion('kind', [search, hunt]);
export type SavedDefinition = z.infer<typeof savedDefinitionSchema>;
export type SavedWindow = z.infer<typeof savedWindowSchema>;

const row = z.object({
  id: z.guid(),
  owner_account_id: z.guid(),
  name: viewNameSchema,
  definition: savedDefinitionSchema,
  shared: z.boolean(),
  revision: z.int().positive(),
  created_at: z.date(),
  updated_at: z.date(),
});
export const viewsRecords = {
  saved_event_views: {
    row,
    schema: row.extend({ name: untrustedTextSchema, definition: untrustedTextSchema }),
    untrusted: ['name', 'definition'],
    fromRow(raw: unknown) {
      const r = row.parse(raw);
      return { ...r, name: untrusted(r.name), definition: untrustedJson(r.definition) };
    },
  },
};

// A listing discloses no filter values. Fetching a definition by id always
// rechecks sharing and the expected revision.
export const viewSummarySchema = z.object({
  id: z.guid(),
  kind: viewKindSchema,
  name: untrustedTextSchema,
  owner: untrustedTextSchema,
  mine: z.boolean(),
  shared: z.boolean(),
  revision: z.int().positive(),
  updated_at: z.date(),
});
export const viewDetailSchema = viewSummarySchema.extend({ definition: untrustedTextSchema });

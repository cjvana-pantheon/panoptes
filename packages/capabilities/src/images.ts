// images.list: container image references resolved by the image scan, with their cached digest
// inspection (operating system release, package count) and open advisory finding count. External
// text from registries and image layers is returned as untrusted text.

import { IMAGE_CLASSES, REGISTRY_OUTCOMES, untrusted, untrustedTextSchema } from '@panoptes/core';
import { z } from 'zod';
import {
  cursorSchema,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';
import { repoNameSchema } from './repos.js';

const untrustedOrNull = untrustedTextSchema.nullable();
const bigintText = z.string().regex(/^[0-9]+$/);

const imageSummarySchema = z.object({
  reference: untrustedTextSchema,
  checked_at: z.date(),
  outcome: z.enum(REGISTRY_OUTCOMES),
  not_run_class: z.enum(IMAGE_CLASSES).nullable(),
  digest: z.string().nullable(),
  digest_outcome: z.enum(REGISTRY_OUTCOMES).nullable(),
  digest_not_run_class: z.enum(IMAGE_CLASSES).nullable(),
  read_at: z.date().nullable(),
  os_id: untrustedOrNull,
  os_version: untrustedOrNull,
  ecosystem: untrustedOrNull,
  layers: z.int().nullable(),
  bytes: bigintText.nullable(),
  packages_count: z.int().min(0),
  open_findings: z.int().min(0),
});

const imageRowSchema = z.object({
  reference: z.string(),
  checked_at: z.date(),
  outcome: z.enum(REGISTRY_OUTCOMES),
  not_run_class: z.enum(IMAGE_CLASSES).nullable(),
  digest: z.string().nullable(),
  digest_outcome: z.enum(REGISTRY_OUTCOMES).nullable(),
  digest_not_run_class: z.enum(IMAGE_CLASSES).nullable(),
  read_at: z.date().nullable(),
  os_id: z.string().nullable(),
  os_version: z.string().nullable(),
  ecosystem: z.string().nullable(),
  layers: z.int().nullable(),
  bytes: bigintText.nullable(),
  packages_count: z.int().min(0),
  open_findings: z.int().min(0),
});

/** How many leading characters of an image reference the cursor carries, paired with a SHA-256 tie-breaker. */
const IMAGE_SORT_PREFIX = 40;
const imageCursorSchema = cursorSchema(
  z.tuple([storedTextSchema(1, IMAGE_SORT_PREFIX * 2), z.string().regex(/^[0-9a-f]{64}$/)])
);

export const imagesList = defineCapability({
  name: 'images.list',
  title: 'List scanned container images',
  description:
    'Lists container image references checked by the image scanner, ordered by reference, with ' +
    'tag resolution status, cached digest inspection (OS release, ecosystem, layers, bytes, ' +
    'package count) and open advisory finding count. Optionally filters by search text, outcome, ' +
    'or watched repository (matching scanned container image assets under that repository). ' +
    'Image references and operating system fields are untrusted text.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    q: storedTextSchema(1, 200).optional(),
    repo: repoNameSchema.optional(),
    outcome: z.enum(REGISTRY_OUTCOMES).optional(),
    limit: pageLimitSchema,
    cursor: imageCursorSchema.optional(),
  }),
  output: pageSchema(imageSummarySchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const { q, cursor } = input;
    const prefix = input.repo === undefined ? null : `image:${input.repo}#`;
    const rows = await db`
      select ir.reference, ir.checked_at, ir.outcome, ir.not_run_class, ir.digest,
             id.outcome as digest_outcome, id.not_run_class as digest_not_run_class,
             id.read_at, id.os_id, id.os_version, id.ecosystem, id.layers, id.bytes,
             left(ir.reference, ${IMAGE_SORT_PREFIX}) as sort_key,
             encode(sha256(convert_to(ir.reference, 'UTF8')), 'hex') as ref_hash,
             coalesce(jsonb_array_length(id.packages), 0)::int as packages_count,
             (
               select count(*)::int
               from findings f join assets a on a.id = f.asset_id
               where a.kind = 'container_image'
                 and f.source = 'intel'
                 and f.status in ('open', 'triaged', 'awaiting_promotion')
                 and (a.name = ir.reference
                      or (ir.digest is not null and a.name = ir.reference || '@' || ir.digest)
                      or (position('@' in ir.reference) > 0
                          and a.name = split_part(ir.reference, '@', 1)
                          and (f.location->>'digest' is null
                               or ir.digest is null
                               or f.location->>'digest' = ir.digest)))
                 ${prefix === null ? db`` : db`and starts_with(a.key, ${prefix})`}
             ) as open_findings
      from image_refs ir
      left join image_digests id on id.digest = ir.digest
      where true
        ${input.outcome === undefined ? db`` : db`and ir.outcome = ${input.outcome}`}
        ${q === undefined ? db`` : db`and strpos(lower(ir.reference), lower(${q}::text)) > 0`}
        ${
          prefix === null
            ? db``
            : db`and exists (
                select 1 from assets a
                where a.kind = 'container_image' and starts_with(a.key, ${prefix})
                  and (a.name = ir.reference
                       or (ir.digest is not null and a.name = ir.reference || '@' || ir.digest)
                       or (position('@' in ir.reference) > 0
                           and a.name = split_part(ir.reference, '@', 1))))`
        }
        ${
          cursor === undefined
            ? db``
            : db`and (left(ir.reference, ${IMAGE_SORT_PREFIX}) collate "C", encode(sha256(convert_to(ir.reference, 'UTF8')), 'hex'))
                     > (${cursor[0]}::text collate "C", ${cursor[1]}::text)`
        }
      order by left(ir.reference, ${IMAGE_SORT_PREFIX}) collate "C",
               encode(sha256(convert_to(ir.reference, 'UTF8')), 'hex')
      limit ${input.limit + 1}`;
    const entries = rows.map((raw) => {
      const row = imageRowSchema.parse(raw);
      const sort = z.object({ sort_key: z.string(), ref_hash: z.string() }).parse(raw);
      return {
        item: {
          ...row,
          reference: untrusted(row.reference),
          os_id: row.os_id === null ? null : untrusted(row.os_id),
          os_version: row.os_version === null ? null : untrusted(row.os_version),
          ecosystem: row.ecosystem === null ? null : untrusted(row.ecosystem),
        },
        sortKey: sort.sort_key,
        refHash: sort.ref_hash,
      };
    });
    return pageFrom(
      entries,
      input.limit,
      (entry) => entry.item,
      (entry) => [entry.sortKey, entry.refHash]
    );
  },
});

export const imagesCapabilities = [imagesList] as const;

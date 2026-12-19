// intel.search and intel.get: the advisories the scanner fetched for the inventory (from OSV and
// GitHub), with their priority signals (CISA known-exploited, EPSS, public exploit marks) and what
// they matched in each repository. Advisory text and package data come from outside the desk, so
// they are returned as untrusted text.

import {
  DEPENDENCY_SCOPES,
  PanoptesError,
  INTEL_MATCH_STATES,
  INVENTORY_ECOSYSTEMS,
  LOWER_REASONS,
  SEVERITIES,
  intelItemFromRow,
  intelItemSchema,
  intelMatchFromRow,
  intelMatchSchema,
  intelSignalSchema,
  untrusted,
  untrustedJson,
  untrustedTextSchema,
} from '@panoptes/core';
import { z } from 'zod';
import {
  cursorSchema,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';
import { repoNameSchema } from './repos.js';

const ITEM_COLUMNS = Object.keys(intelItemSchema.shape).map((column) => `t.${column}`);
const MATCH_COLUMNS = Object.keys(intelMatchSchema.shape).map((column) => `m.${column}`);
const SIGNAL_COLUMNS = Object.keys(intelSignalSchema.shape).map((column) => `s.${column}`);

const count = z.int().min(0);
const advisorySchema = intelItemSchema.omit({ affected: true }).extend({
  identifiers: untrustedTextSchema,
  sources: untrustedTextSchema,
  kev: z.boolean(),
  epss: z.number().nullable(),
  matches: z.object({ open: count, awaiting_promotion: count, suppressed: count, gone: count }),
});

const extrasSchema = z.object({
  kev: z.boolean(),
  epss: z.number().nullable(),
  sev_rank: z.int(),
  counts: z.record(z.string(), z.int()),
});

function advisoryFrom(row: unknown) {
  const item = intelItemFromRow(row);
  const { kev, epss, sev_rank: rank, counts } = extrasSchema.parse(row);
  const advisory: z.infer<typeof advisorySchema> = {
    id: item.id,
    key: item.key,
    identifiers: untrustedJson(item.identifiers),
    title: item.title,
    summary: item.summary,
    exploited: item.exploited,
    exploit_available: item.exploit_available,
    severity: item.severity,
    sources: untrustedJson(item.sources),
    review_state: item.review_state,
    published_at: item.published_at,
    modified_at: item.modified_at,
    kev,
    epss,
    matches: {
      open: counts.open ?? 0,
      awaiting_promotion: counts.awaiting_promotion ?? 0,
      suppressed: counts.suppressed ?? 0,
      gone: counts.gone ?? 0,
    },
  };
  return { advisory, rank };
}

const intelCursorSchema = cursorSchema(z.tuple([z.string().regex(/^[0-5]$/), cursorUuidPart]));

export const intelSearch = defineCapability({
  name: 'intel.search',
  title: 'Search advisories',
  description:
    'Lists the advisories fetched for the inventory, most severe first: each with its ids and ' +
    'aliases, title, severity, whether CISA lists it as exploited, its highest EPSS score, and ' +
    'how many of its matches are open, awaiting promotion, suppressed or gone. By default only ' +
    'advisories with a match; filters by repository, ecosystem, exact package name, match state, ' +
    'severity, exploited, and a search string found in the id or title, ignoring letter case.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    q: storedTextSchema(1, 200).optional(),
    repo: repoNameSchema.optional(),
    ecosystem: z.enum(INVENTORY_ECOSYSTEMS).optional(),
    package: storedTextSchema(1, 500).optional(),
    state: z.enum(INTEL_MATCH_STATES).optional(),
    severity: z.enum(SEVERITIES).optional(),
    exploited: z.boolean().optional(),
    matched_only: z.boolean().default(true),
    limit: pageLimitSchema,
    cursor: intelCursorSchema.optional(),
  }),
  output: pageSchema(advisorySchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const { q, cursor } = input;
    const matchFilter =
      input.repo !== undefined ||
      input.ecosystem !== undefined ||
      input.package !== undefined ||
      input.state !== undefined;
    const rows = await db`
      select ${db(ITEM_COLUMNS)},
             coalesce(array_position(${SEVERITIES}::text[], t.severity), 0) as sev_rank,
             coalesce(sig.kev, false) as kev, sig.epss,
             coalesce(cnt.counts, '{}'::jsonb) as counts
      from intel_items t
      left join lateral (
        select bool_or(s.kev) as kev, max(s.epss) as epss
        from intel_signals s
        where s.cve in (select jsonb_array_elements_text(t.identifiers))
      ) sig on true
      left join lateral (
        select jsonb_object_agg(state, n) as counts
        from (select m.state, count(*)::int as n from intel_matches m
              where m.intel_item_id = t.id group by m.state) c
      ) cnt on true
      where true
        ${input.matched_only ? db`and exists (select 1 from intel_matches m where m.intel_item_id = t.id)` : db``}
        ${
          matchFilter
            ? db`and exists (
                select 1 from intel_matches m join repos r on r.id = m.repo_id
                where m.intel_item_id = t.id
                  ${input.repo === undefined ? db`` : db`and r.name = ${input.repo}`}
                  ${input.ecosystem === undefined ? db`` : db`and m.ecosystem = ${input.ecosystem}`}
                  ${input.package === undefined ? db`` : db`and m.package = ${input.package}`}
                  ${input.state === undefined ? db`` : db`and m.state = ${input.state}`})`
            : db``
        }
        ${input.severity === undefined ? db`` : db`and t.severity = ${input.severity}`}
        ${input.exploited === undefined ? db`` : db`and coalesce(sig.kev, false) = ${input.exploited}`}
        ${
          q === undefined
            ? db``
            : db`and (strpos(lower(t.key), lower(${q}::text)) > 0
                      or strpos(lower(t.title), lower(${q}::text)) > 0
                      or strpos(lower(t.identifiers::text), lower(${q}::text)) > 0)`
        }
        ${
          cursor === undefined
            ? db``
            : db`and (coalesce(array_position(${SEVERITIES}::text[], t.severity), 0), t.id)
                     < (${Number(cursor[0])}::int, ${cursor[1]}::uuid)`
        }
      order by coalesce(array_position(${SEVERITIES}::text[], t.severity), 0) desc, t.id desc
      limit ${input.limit + 1}`;
    const advisories = rows.map(advisoryFrom);
    return pageFrom(
      advisories,
      input.limit,
      (entry) => entry.advisory,
      (entry) => [String(entry.rank), entry.advisory.id]
    );
  },
});

const matchViewSchema = intelMatchSchema.extend({
  repo: repoNameSchema,
  finding_severity: z.enum(SEVERITIES).nullable(),
  scope: z.enum(DEPENDENCY_SCOPES).nullable(),
  shipped_in: z.array(untrustedTextSchema),
  fixed_version: untrustedTextSchema.nullable(),
  lowered_from: z.enum(SEVERITIES).nullable(),
  lowered_reason: z.enum(LOWER_REASONS).nullable(),
});

const refinementSchema = z.object({
  finding_severity: z.enum(SEVERITIES).nullable(),
  f_scope: z.enum(DEPENDENCY_SCOPES).nullable().catch(null),
  f_shipped_in: z.array(z.string()).nullable().catch(null),
  f_fixed_version: z.string().nullable().catch(null),
  f_lowered_from: z.enum(SEVERITIES).nullable().catch(null),
  f_lowered_reason: z.enum(LOWER_REASONS).nullable().catch(null),
});

export const intelGet = defineCapability({
  name: 'intel.get',
  title: 'Get an advisory',
  description:
    'Returns one advisory by its id (an OSV, GHSA or MAL id as fetched): its aliases, title, ' +
    'details, severity, the affected packages and version ranges as published, the CISA known ' +
    'exploited, EPSS and public exploit signals of each CVE it names, and each repository package ' +
    'it matched, with versions per branch, state, why it was suppressed, and from its finding the ' +
    'severity filed, scope, where it ships, the lowest fix, and why the platform lowered it.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({ key: storedTextSchema(1, 300) }),
  output: intelItemSchema.extend({
    identifiers: untrustedTextSchema,
    affected: untrustedTextSchema,
    sources: untrustedTextSchema,
    signals: z.array(intelSignalSchema),
    matches: z.array(matchViewSchema),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`select ${db(ITEM_COLUMNS)} from intel_items t where t.key = ${input.key}`;
    if (rows[0] === undefined) {
      throw new PanoptesError('not_found', 'No advisory has this id.');
    }
    const item = intelItemFromRow(rows[0]);
    const signals = await db`
      select ${db(SIGNAL_COLUMNS)} from intel_signals s
      where s.cve in (
        select jsonb_array_elements_text(t.identifiers) from intel_items t where t.id = ${item.id})
      order by s.cve`;
    const matches = await db`
      select ${db(MATCH_COLUMNS)}, r.name as repo, f.severity as finding_severity,
             f.evidence ->> 'scope' as f_scope,
             case when jsonb_typeof(f.evidence -> 'shipped_in') = 'array'
                  then array(select jsonb_array_elements_text(f.evidence -> 'shipped_in')) end
               as f_shipped_in,
             f.evidence ->> 'fixed_version' as f_fixed_version,
             f.evidence -> 'lowered' ->> 'from' as f_lowered_from,
             f.evidence -> 'lowered' ->> 'reason' as f_lowered_reason
      from intel_matches m join repos r on r.id = m.repo_id
      left join findings f on f.id = m.finding_id
      where m.intel_item_id = ${item.id}
      order by r.name collate "C", m.ecosystem, m.package collate "C"`;
    return {
      ...item,
      identifiers: untrustedJson(item.identifiers),
      affected: untrustedJson(item.affected),
      sources: untrustedJson(item.sources),
      signals: signals.map((row) => intelSignalSchema.parse(row)),
      matches: matches.map((row) => {
        const refined = refinementSchema.parse(row);
        return {
          ...intelMatchFromRow(row),
          repo: z.object({ repo: repoNameSchema }).parse(row).repo,
          finding_severity: refined.finding_severity,
          scope: refined.f_scope,
          shipped_in: (refined.f_shipped_in ?? []).slice(0, 20).map((text) => untrusted(text)),
          fixed_version:
            refined.f_fixed_version === null ? null : untrusted(refined.f_fixed_version),
          lowered_from: refined.f_lowered_from,
          lowered_reason: refined.f_lowered_reason,
        };
      }),
    };
  },
});

export const intelCapabilities = [intelSearch, intelGet] as const;
